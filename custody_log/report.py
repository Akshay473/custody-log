"""Markdown custody report."""
from .core import head_hash, verify_chain


def build_report(entries, title="Chain of custody report"):
    problems = verify_chain(entries)
    status = "INTACT" if not problems else "BROKEN"
    lines = ["# " + title, ""]
    lines.append("Log integrity: **%s** (%d entries)" % (status, len(entries)))
    lines.append("")
    lines.append("Head hash: `%s`" % head_hash(entries))
    lines.append("")
    if problems:
        lines.append("Problems found:")
        lines.extend("- " + p for p in problems)
        lines.append("")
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
        lines.append("| # | Time (UTC) | Action | From | To | Reason |")
        lines.append("|---|---|---|---|---|---|")
        for e in rows:
            lines.append("| %d | %s | %s | %s | %s | %s |" % (
                e["index"], e["timestamp"], e["action"], e["from"] or "-", e["to"],
                str(e["reason"]).replace("|", "/")))
        lines.append("")
    lines.append("This report was generated from the log. It shows the log has not been edited since the head hash above was produced; it does not prove who the people named are.")
    return "\n".join(lines) + "\n"
