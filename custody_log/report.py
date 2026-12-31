"""Markdown custody report.

With a profile, the report follows that organisation's column order and names
the format it used, including the profile file's own SHA-256. Columns a profile
does not mention but an entry does carry are still printed, so nothing recorded
is hidden by a profile.
"""
from .core import head_hash, verify_chain
from .signing import check_entry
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
        if any(e.get("signed_by") for e in entries):
            base.append("signed_by")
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


def build_report(entries, title=None, profile=None, keys=None):
    problems = verify_chain(entries)
    signed = [e for e in entries if "signature" in e]
    sig_problems = []
    if keys is not None:
        for e in signed:
            sig_problems.extend(check_entry(e, keys))
    # A signature that does not check out means the entry is not what was
    # signed, so the report must not open by calling the log intact.
    status = "INTACT" if not problems and not sig_problems else "BROKEN"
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
    if signed:
        if keys is None:
            lines.append("Signatures: %d of %d entries signed (not checked here; pass --keys to check)"
                         % (len(signed), len(entries)))
        else:
            if sig_problems:
                lines.append("Signatures: %d of %d entries signed, **%d problem%s**"
                             % (len(signed), len(entries), len(sig_problems),
                                "" if len(sig_problems) == 1 else "s"))
                lines.extend("- " + p for p in sig_problems)
            else:
                lines.append("Signatures: %d of %d entries signed, all valid" % (len(signed), len(entries)))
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
        if first.get("sha256"):
            lines.append("- SHA-256: `%s`" % first["sha256"])
        else:
            lines.append("- SHA-256: not hashed (recorded from a register, no file)")
        lines.append("- Size: %d bytes" % first["size_bytes"])
        lines.append("- Current holder: %s" % rows[-1]["to"])
        lines.append("- Exhibit head hash: `%s`" % rows[-1]["entry_hash"])
        lines.append("")
        labels = [profile.label(c) if profile is not None else _default_label(c) for c in columns]
        lines.append("| " + " | ".join(labels) + " |")
        lines.append("|" + "---|" * len(columns))
        for e in rows:
            lines.append("| " + " | ".join(_cell(_value(e, c)) for c in columns) + " |")
        lines.append("")
    lines.append("This report was generated from the log. It shows the log has not been edited since the head hash above was produced; it does not prove who the people named are.")
    return "\n".join(lines) + "\n"
