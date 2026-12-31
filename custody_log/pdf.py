"""PDF report, written with the standard library only.

This is a small PDF 1.4 writer: a handful of objects, one content stream per
page, the three base fonts (Helvetica, Helvetica-Bold, Courier) and no
compression. Prose is set in Helvetica and wrapped by character count; tables
are set in Courier so column widths are exact.

Honest limits, also in the README: the base fonts cover Latin-1 only, so a
character outside it is written as "?". Nothing here is a typesetting engine -
for a styled form, use the Markdown report and your own template.
"""
from .report import _columns, _value

PAGE_W = 595
PAGE_H = 842
MARGIN_X = 50
MARGIN_TOP = 55
MARGIN_BOTTOM = 55
TABLE_MARGIN_X = 35

BODY = 10
HEADING = 12
TITLE = 16
TABLE = 6.5
LEADING = 13.5

# Character width in em for Courier is 0.6; Helvetica averages about 0.5.
COURIER_EM = 0.6
HELVETICA_EM = 0.5


def _escape(text):
    out = []
    for ch in text:
        if ch in "()\\":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _encode(text):
    """PDF base fonts take Latin-1. Anything else becomes '?'."""
    return _escape(text.encode("latin-1", "replace").decode("latin-1"))


def _wrap(text, width):
    """Wrap prose to a character count, breaking long words."""
    words = str(text).split()
    if not words:
        return [""]
    lines, line = [], words[0]
    for w in words[1:]:
        if len(line) + 1 + len(w) <= width:
            line += " " + w
        else:
            lines.append(line)
            line = w
    lines.append(line)
    out = []
    for ln in lines:
        while len(ln) > width:
            out.append(ln[:width])
            ln = ln[width:]
        out.append(ln)
    return out


def _cell_wrap(text, width):
    text = str(text).replace("\n", " ")
    if not text:
        return [""]
    out = []
    for ln in _wrap(text, width):
        out.append(ln)
    return out or [""]


def _longest_word(text):
    words = str(text).split()
    return max([len(w) for w in words] or [0])


def _column_widths(headers, rows, total):
    """Widths that fit whole words where possible, then the page.

    Sizing on the longest word (not the longest cell) keeps values readable:
    a long reason wraps between words instead of being cut mid-token.
    """
    natural = []
    for i, h in enumerate(headers):
        w = _longest_word(h)
        for r in rows:
            w = max(w, _longest_word(r[i]))
        natural.append(min(max(w, 4), 40))
    seps = 3 * (len(headers) - 1)
    budget = total - seps
    if sum(natural) <= budget:
        widths = list(natural)
        widths[-1] += budget - sum(widths)
        return widths
    widths = [max(6, int(n * budget / sum(natural))) for n in natural]
    while sum(widths) > budget:
        i = widths.index(max(widths))
        widths[i] -= 1
    while sum(widths) < budget:
        i = widths.index(min(widths))
        widths[i] += 1
    return widths


class _Page:
    def __init__(self):
        self.ops = []

    def text(self, x, y, text, font, size):
        self.ops.append("BT /%s %.2f Tf 1 0 0 1 %.2f %.2f Tm (%s) Tj ET"
                        % (font, size, x, y, _encode(text)))


class PdfWriter:
    def __init__(self):
        self.pages = []
        self.page = None
        self.y = 0
        self.new_page()

    def new_page(self):
        self.page = _Page()
        self.pages.append(self.page)
        self.y = PAGE_H - MARGIN_TOP

    def need(self, height):
        if self.y - height < MARGIN_BOTTOM:
            self.new_page()

    def line(self, text, font="F1", size=BODY, leading=None, indent=0):
        leading = leading or size + 3.5
        self.need(leading)
        self.page.text(MARGIN_X + indent, self.y, text, font, size)
        self.y -= leading

    def gap(self, points=8):
        self.y -= points

    def table(self, headers, rows):
        total = int((PAGE_W - 2 * TABLE_MARGIN_X) / (COURIER_EM * TABLE))
        widths = _column_widths(headers, rows, total)
        indent = TABLE_MARGIN_X - MARGIN_X
        head_chunks = [_cell_wrap(h, w) for h, w in zip(headers, widths)]
        for n in range(max(len(c) for c in head_chunks)):
            cells = [(c[n] if n < len(c) else "").ljust(widths[i])
                     for i, c in enumerate(head_chunks)]
            self.line(" | ".join(cells), "F3", TABLE, indent=indent)
        self.line("-" * (sum(widths) + 3 * (len(widths) - 1)), "F3", TABLE, indent=indent)
        for row in rows:
            chunks = [_cell_wrap(row[i], widths[i]) for i in range(len(widths))]
            height = max(len(c) for c in chunks)
            for n in range(height):
                cells = [(c[n] if n < len(c) else "").ljust(widths[i])
                         for i, c in enumerate(chunks)]
                self.line(" | ".join(cells), "F3", TABLE, indent=indent)

    def bytes(self):
        return _serialize(self.pages)


def _serialize(pages):
    objects = []          # list of bytes, index 0 is object 1
    n_pages = len(pages)
    font_ids = {"F1": 3, "F2": 4, "F3": 5}
    first_page = 6
    page_ids = [first_page + 2 * i for i in range(n_pages)]

    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join("%d 0 R" % pid for pid in page_ids)
    objects.append(("<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, n_pages)).encode("latin-1"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

    for i, page in enumerate(pages):
        pid = page_ids[i]
        content_id = pid + 1
        footer_y = MARGIN_BOTTOM - 25
        page.text(MARGIN_X, footer_y, "Page %d of %d" % (i + 1, n_pages), "F1", 8)
        stream = "\n".join(page.ops).encode("latin-1")
        objects.append(("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] "
                        "/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                        "/Contents %d 0 R >>" % (PAGE_W, PAGE_H, content_id)).encode("latin-1"))
        objects.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += ("%d 0 obj\n" % i).encode("latin-1") + body + b"\nendobj\n"
    xref_at = len(out)
    out += ("xref\n0 %d\n" % (len(objects) + 1)).encode("latin-1")
    out += b"0000000000 65535 f \n"
    for off in offsets[1:]:
        out += ("%010d 00000 n \n" % off).encode("latin-1")
    out += ("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
            % (len(objects) + 1, xref_at)).encode("latin-1")
    return bytes(out)


def build_pdf(entries, title=None, profile=None, keys=None):
    """Render the same content as the Markdown report, as PDF bytes."""
    from .core import head_hash, verify_chain

    problems = verify_chain(entries)
    signed = [e for e in entries if "signature" in e]
    bad = []
    if keys is not None:
        from .signing import check_entry
        for e in signed:
            bad.extend(check_entry(e, keys))
    # A signature that does not check out means the entry is not what was
    # signed, so the PDF must not open by calling the log intact.
    status = "INTACT" if not problems and not bad else "BROKEN"
    if title is None:
        title = profile.title if profile is not None else "Chain of custody report"

    pdf = PdfWriter()
    for chunk in _wrap(title, int((PAGE_W - 2 * MARGIN_X) / (HELVETICA_EM * TITLE))):
        pdf.line(chunk, "F2", TITLE, leading=TITLE + 6)
    pdf.gap(4)
    pdf.line("Log integrity: %s (%d entries)" % (status, len(entries)), "F1", HEADING)
    pdf.line("Head hash: %s" % head_hash(entries), "F3", 8)
    cases = sorted({e["case_id"] for e in entries if e.get("case_id")})
    if len(cases) == 1:
        pdf.line("Case: %s" % cases[0], "F1", 10)
    elif cases:
        pdf.line("Cases: %s" % ", ".join(cases), "F1", 10)
    if profile is not None:
        pdf.line("Format: %s (profile sha256 %s)" % (profile.name, profile.sha256), "F1", 9)
    if signed:
        if keys is None:
            pdf.line("Signatures: %d of %d entries signed (not checked here)"
                     % (len(signed), len(entries)), "F1", 9)
        else:
            if bad:
                pdf.line("Signatures: %d of %d entries signed, %d problems"
                         % (len(signed), len(entries), len(bad)), "F1", 9)
            else:
                pdf.line("Signatures: %d of %d entries signed, all valid"
                         % (len(signed), len(entries)), "F1", 9)
    pdf.gap(6)

    if problems:
        pdf.line("Problems found:", "F2", BODY)
        for p in problems:
            for ln in _wrap("- " + p, 90):
                pdf.line(ln, "F1", BODY, indent=6)
        pdf.gap(6)

    columns = _columns(entries, profile)
    headers = [profile.label(c) if profile is not None else _default_label(c) for c in columns]

    ids = []
    for e in entries:
        if e["evidence_id"] not in ids:
            ids.append(e["evidence_id"])

    for eid in ids:
        rows = [e for e in entries if e["evidence_id"] == eid]
        first = rows[0]
        pdf.need(90)
        pdf.gap(6)
        pdf.line("%s: %s" % (eid, first["filename"]), "F2", HEADING)
        if first.get("sha256"):
            pdf.line("SHA-256: %s" % first["sha256"], "F3", 8)
        else:
            pdf.line("SHA-256: not hashed (recorded from a register, no file)", "F1", 9)
        pdf.line("Size: %d bytes" % first["size_bytes"], "F1", 9)
        pdf.line("Current holder: %s" % rows[-1]["to"], "F1", 9)
        pdf.line("Exhibit head hash: %s" % rows[-1]["entry_hash"], "F3", 8)
        pdf.gap(4)
        table_rows = [[_value(e, c) for c in columns] for e in rows]
        pdf.table(headers, table_rows)
        pdf.gap(10)

    pdf.gap(4)
    note = ("This report was generated from the log. It shows the log has not been edited since "
            "the head hash above was produced; it does not prove who the people named are.")
    for ln in _wrap(note, 92):
        pdf.line(ln, "F1", 9)
    return pdf.bytes()


def _default_label(key):
    from .profile import BUILTIN_LABELS
    return BUILTIN_LABELS.get(key, key.replace("_", " ").capitalize())
