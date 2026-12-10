"""Markdown custody report.

With a profile, the report follows that organisation's column order and names
the format it used, including the profile file's own SHA-256. Columns a profile
does not mention but an entry does carry are still printed, so nothing recorded
is hidden by a profile.
"""
from .core import head_hash, verify_chain
from .profile import BUILTIN_LABELS

DEFAULT_TITLE = "Chain of custody report"


def _cell(value):
    if value is None:
        return ""
    return str(value).replace("|", "/").replace("\n", " ")


def _columns(entries, profile):
    if profile is None:
        base = ["index", "timestamp", "action", "from", "to", "reason"]
        if any(e.get("case_id") for e in entries):
            base.insert(1, "case_id")
        return base
    columns = list(profile.columns)
    for e in entries:
        for key in sorted(e.get("fields", {})):
            if key not in columns:
                columns.append(key)
    return columns


def _value(entry, key):
    if key == "from":
        return entry.get("from") or "-"
    if key in entry:
        return entry.get(key)
    return entry.get("fields", {}).get(key, "")


def _default_label(key):
    return BUILTIN_LABELS.get(key, key.replace("_", " ").capitalize())


def build_report(entries, title=None, profile=None):
    problems = verify_chain(entries)
    status = "INTACT" if not problems else "BROKEN"
    if title is None:
        title = profile.title if profile is not None else DEFAULT_TITLE
    lines = ["# " + title, ""]
    lines.append("Log integrity: **%s** (%d entries)" % (status, len(entries)))
    lines.append("")
    lines.append("Head hash: `%s`" % head_hash(entries))
    found = sorted({e["case_id"] for e in entries if e.get("case_id")})
    if len(found) == 1:
        lines.append("")
        lines.append("Case: **%s**" % found[0])
    elif found:
        lines.append("")
        lines.append("Cases: **%s**" % ", ".join(found))
    lines.append("")
    if profile is not None:
        lines.append("Format: %s (profile sha256 `%s`)" % (profile.name, profile.sha256))
        lines.append("")
    if problems:
        lines.append("Problems found:")
        lines.extend("- " + p for p in problems)
        lines.append("")
    columns = _columns(entries, profile)
    ids = []
    for e in entries:
        if e["evidence_id"] not in ids:
            ids.append(e["evidence_id"])
    for eid in ids:
        rows = [e for e in entries if e["evidence_id"] == eid]
        first = rows[0]
        lines.append("## %s: %s" % (eid, first["filename"]))
        lines.append("")
        lines.append("- SHA-256: `%s`" % first["sha256"])
        lines.append("- Size: %d bytes" % first["size_bytes"])
        lines.append("- Current holder: %s" % rows[-1]["to"])
        lines.append("")
        labels = [profile.label(c) if profile is not None else _default_label(c) for c in columns]
        lines.append("| " + " | ".join(labels) + " |")
        lines.append("|" + "---|" * len(columns))
        for e in rows:
            lines.append("| " + " | ".join(_cell(_value(e, c)) for c in columns) + " |")
        lines.append("")
    lines.append("This report was generated from the log. It shows the log has not been edited since the head hash above was produced; it does not prove who the people named are.")
    return "\n".join(lines) + "\n"
