"""Read a lab's existing register and turn it into log entries.

Two formats, both with the standard library only: CSV (the `csv` module) and
XLSX (a zip of XML, read with `zipfile` and `xml.etree`). Nothing is written
until the whole sheet has been read and checked, so a bad row cannot leave a
half-imported log.

Honest limits, also in the README: the import trusts the register. Dates,
names and exhibit numbers are recorded as typed there; nothing checks them.
An exhibit is only hashed when its file is found, and a row imported without
a file says so in the entry.
"""
import csv
import io
import os
import re
import zipfile
from xml.etree import ElementTree

from .core import CustodyError

# Column names the importer recognises without being told.
GUESSES = {
    "evidence_id": ["exhibit no", "exhibit number", "exhibit id", "evidence id", "item no",
                    "item number", "exhibit", "id"],
    "filename": ["file", "filename", "file name", "evidence file"],
    "actor": ["collected by", "officer", "investigating officer", "io", "holder", "recovered by"],
    "reason": ["description", "item", "details", "reason", "notes", "particulars"],
    "case_id": ["case no", "case number", "case id", "case"],
    "timestamp": ["date", "date collected", "collected on", "seized on", "date/time"],
}

FIELD_LABELS = {
    "evidence_id": "exhibit id",
    "filename": "file name",
    "actor": "holder",
    "reason": "description",
    "case_id": "case id",
    "timestamp": "date",
}

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def _norm(text):
    return re.sub(r"\s+", " ", str(text or "").strip().lower())


def read_csv(path, delimiter=",", skip_rows=0):
    if not os.path.exists(path):
        raise CustodyError("register not found: %s" % path)
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f, delimiter=delimiter))
    return _table(rows, skip_rows)


def _table(rows, skip_rows=0):
    rows = [r for r in rows if any(str(c).strip() for c in r)]
    if skip_rows:
        rows = rows[skip_rows:]
    if not rows:
        raise CustodyError("the register has no rows")
    headers = [str(h).strip() for h in rows[0]]
    body = []
    for r in rows[1:]:
        body.append([str(c).strip() for c in r])
    return headers, body


def _col(ref):
    letters = "".join(ch for ch in ref if ch.isalpha())
    n = 0
    for ch in letters:
        n = n * 26 + (ord(ch.upper()) - 64)
    return n - 1


def read_xlsx(path, sheet_index=0, skip_rows=0):
    if not os.path.exists(path):
        raise CustodyError("register not found: %s" % path)
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        raise CustodyError("%s is not an .xlsx file (it is not a zip)" % path)
    with zf:
        names = zf.namelist()
        shared = []
        if "xl/sharedStrings.xml" in names:
            root = ElementTree.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in root.findall("m:si", NS):
                shared.append("".join(t.text or "" for t in si.iter(
                    "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}t")))
        sheets = sorted(n for n in names if n.startswith("xl/worksheets/sheet"))
        if not sheets:
            raise CustodyError("%s has no worksheet" % path)
        if sheet_index >= len(sheets):
            raise CustodyError("%s has %d worksheets, asked for number %d"
                               % (path, len(sheets), sheet_index + 1))
        root = ElementTree.fromstring(zf.read(sheets[sheet_index]))
        rows = []
        for row in root.iter("{http://schemas.openxmlformats.org/spreadsheetml/2006/main}row"):
            cells = {}
            for c in row:
                ref = c.get("r") or ""
                kind = c.get("t")
                if kind == "inlineStr":
                    text = "".join(t.text or "" for t in c.iter(
                        "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}t"))
                else:
                    v = c.find("m:v", NS)
                    text = v.text if v is not None else ""
                    if kind == "s" and text not in ("", None):
                        try:
                            text = shared[int(text)]
                        except (ValueError, IndexError):
                            text = ""
                cells[_col(ref)] = text
            if cells:
                width = max(cells) + 1
                rows.append([cells.get(i, "") for i in range(width)])
    return _table(rows, skip_rows)


def read_register(path, sheet_index=0, skip_rows=0):
    lower = path.lower()
    if lower.endswith(".csv"):
        return read_csv(path, skip_rows=skip_rows)
    if lower.endswith(".tsv"):
        return read_csv(path, delimiter="\t", skip_rows=skip_rows)
    if lower.endswith(".xlsx") or lower.endswith(".xlsm"):
        return read_xlsx(path, sheet_index, skip_rows)
    raise CustodyError("unsupported register type: %s (use .csv or .xlsx)" % path)


def guess_mapping(headers):
    found = {}
    lowered = [_norm(h) for h in headers]
    for field, candidates in GUESSES.items():
        for want in candidates:
            if want in lowered:
                found[field] = headers[lowered.index(want)]
                break
    return found


def parse_mapping(pairs):
    """Turn ['field=Column', ...] into {field: column}."""
    out = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise CustodyError("--map %r is not field=Column" % pair)
        field, column = pair.split("=", 1)
        field = field.strip()
        if field not in FIELD_LABELS:
            raise CustodyError("--map: unknown field %r (use %s)"
                               % (field, ", ".join(sorted(FIELD_LABELS))))
        out[field] = column.strip()
    return out


def _files_named_like(evidence_dir, exhibit_id):
    """Files in the folder whose name is the exhibit id plus an extension."""
    found = []
    prefix = exhibit_id + "."
    for name in sorted(os.listdir(evidence_dir)):
        full = os.path.join(evidence_dir, name)
        if not os.path.isfile(full):
            continue
        if name == exhibit_id or name.startswith(prefix):
            found.append(full)
    return found


def plan(headers, rows, mapping, evidence_dir=None, default_actor=None, default_case=None):
    """Work out the entries this register would create.

    Returns (plans, skipped, problems). Each plan is a dict of the values for
    one exhibit; skipped holds rows that could not be used with the reason.
    """
    missing = [f for f in ("evidence_id",) if f not in mapping]
    if missing:
        raise CustodyError("the register needs an exhibit id column; pass --map evidence_id=<column>")
    index = {}
    for field, column in mapping.items():
        if column not in headers:
            raise CustodyError("column %r (for %s) is not in the register" % (column, FIELD_LABELS[field]))
        index[field] = headers.index(column)

    plans, skipped = [], []
    seen = set()
    for n, row in enumerate(rows, 2):
        def value(field):
            i = index.get(field)
            if i is None or i >= len(row):
                return ""
            return row[i].strip()

        eid = value("evidence_id")
        if not eid:
            skipped.append((n, "no exhibit id"))
            continue
        if eid in seen:
            skipped.append((n, "exhibit id %s appears twice" % eid))
            continue
        seen.add(eid)
        filename = value("filename") or eid
        path = None
        if evidence_dir:
            candidate = os.path.join(evidence_dir, os.path.basename(filename))
            if os.path.isfile(candidate):
                path = candidate
            else:
                # A lab usually stores the file under the exhibit id with an
                # extension, so "EV-001" in the register means EV-001.pdf on
                # disk. Only a single match is used; two files under the same
                # id are left for a person to sort out.
                hits = _files_named_like(evidence_dir, eid)
                if len(hits) == 1:
                    path = hits[0]
                    filename = os.path.basename(path)
        plans.append({
            "row": n,
            "evidence_id": eid,
            "filename": filename,
            "path": path,
            "actor": value("actor") or default_actor,
            "reason": value("reason") or "imported from register",
            "case_id": value("case_id") or default_case,
            "timestamp": value("timestamp"),
        })
    return plans, skipped, []


def xlsx_bytes(sheet_rows, sheet_name="Register"):
    """Build a small .xlsx in memory, used by the tests and the demo."""
    def cell(col, row, text):
        ref = ""
        n = col + 1
        while n:
            n, rem = divmod(n - 1, 26)
            ref = chr(65 + rem) + ref
        ref += str(row)
        return '<c r="%s" t="inlineStr"><is><t>%s</t></is></c>' % (
            ref, str(text).replace("&", "&amp;").replace("<", "&lt;"))

    body = []
    for r, row in enumerate(sheet_rows, 1):
        cells = "".join(cell(c, r, v) for c, v in enumerate(row))
        body.append('<row r="%d">%s</row>' % (r, cells))
    sheet = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             '<sheetData>%s</sheetData></worksheet>' % "".join(body))
    workbook = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="%s" sheetId="1" r:id="rId1"/></sheets></workbook>' % sheet_name)
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
            'relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
    content_types = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                     '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                     '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.'
                     'relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                     '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.'
                     'openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                     '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.'
                     'openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels",
                    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                    'relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/_rels/workbook.xml.rels", rels)
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()
