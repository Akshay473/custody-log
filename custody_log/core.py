"""Core log logic. Standard library only.

Each log line is one JSON entry. Every entry stores the SHA-256 of the
previous entry (prev_hash) and its own hash (entry_hash), so editing or
removing an entry in the middle breaks the chain and verify reports it.
"""
import hashlib
import json
import os
from datetime import datetime, timezone

GENESIS = "0" * 64
CHUNK = 1024 * 1024


class CustodyError(Exception):
    pass


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            block = f.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def compute_entry_hash(entry):
    # The signature is not part of the hashed body: it signs the hash, so
    # including it would be circular. signed_by is hashed, so it cannot be
    # swapped without breaking both checks.
    body = {k: v for k, v in entry.items() if k not in ("entry_hash", "signature")}
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def read_log(path):
    """Return the list of entries. Raises CustodyError on unreadable lines."""
    if not os.path.exists(path):
        raise CustodyError("log not found: %s (run 'init' first)" % path)
    entries = []
    with open(path, "r", encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                raise CustodyError("line %d is not valid JSON" % n)
            if not isinstance(entry, dict):
                raise CustodyError("line %d is not a JSON object" % n)
            entries.append(entry)
    return entries


def init_log(path):
    if os.path.exists(path):
        raise CustodyError("log already exists: %s" % path)
    open(path, "w", encoding="utf-8").close()


def head_hash(entries):
    return entries[-1]["entry_hash"] if entries else GENESIS


def exhibit_prev(entries, evidence_id):
    """Hash of the last entry recorded for this exhibit (GENESIS if none)."""
    last = GENESIS
    for e in entries:
        if e.get("evidence_id") == evidence_id:
            last = e.get("entry_hash")
    return last


def exhibit_head(entries, evidence_id):
    """Head hash of one exhibit's own chain."""
    rows = [e for e in entries if e.get("evidence_id") == evidence_id]
    if not rows:
        raise CustodyError("unknown evidence id: %s" % evidence_id)
    return rows[-1].get("entry_hash")


def case_of(entries, evidence_id):
    """Case id recorded for this exhibit, or "" if it has none."""
    case = ""
    for e in entries:
        if e.get("evidence_id") == evidence_id and e.get("case_id"):
            case = e["case_id"]
    return case


def _append(path, fields, timestamp=None, sign_with=None):
    entries = read_log(path)
    problems = verify_chain(entries)
    if problems:
        raise CustodyError("log fails verification, refusing to append: " + problems[0])
    entry = {
        "index": len(entries) + 1,
        "timestamp": timestamp or now_utc(),
    }
    entry.update(fields)
    entry["prev_hash"] = head_hash(entries)
    if sign_with is not None:
        # signed_by is part of the hashed body; only the signature sits outside it.
        entry["signed_by"] = sign_with[0]
    entry["entry_hash"] = compute_entry_hash(entry)
    if sign_with is not None:
        from .signing import sign_entry
        sign_entry(entry, sign_with[0], sign_with[1])
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def add_evidence(path, file_path, actor, reason, evidence_id=None, timestamp=None, extra_fields=None,
                 case_id=None, sign_with=None):
    if os.path.isdir(file_path):
        raise CustodyError("%s is a folder, not a file to record" % file_path)
    if not os.path.isfile(file_path):
        raise CustodyError("file not found: %s" % file_path)
    entries = read_log(path)
    existing = {e.get("evidence_id") for e in entries}
    if evidence_id is None:
        evidence_id = "EV-%03d" % (len({e["evidence_id"] for e in entries}) + 1)
    if evidence_id in existing:
        raise CustodyError("evidence id already used: %s" % evidence_id)
    fields = {
        "action": "add",
        "evidence_id": evidence_id,
        "filename": os.path.basename(file_path),
        "sha256": sha256_file(file_path),
        "size_bytes": os.path.getsize(file_path),
        "actor": actor,
        "from": "",
        "to": actor,
        "reason": reason,
    }
    if case_id:
        fields["case_id"] = case_id
        fields["prev_exhibit_hash"] = GENESIS
    if extra_fields:
        fields["fields"] = dict(sorted(extra_fields.items()))
    return _append(path, fields, timestamp, sign_with)


def add_record(path, filename, actor, reason, evidence_id=None, case_id=None, extra_fields=None,
               sign_with=None, timestamp=None):
    """Record an exhibit from a register when there is no file to hash.

    The entry says so: sha256 is empty and a no_file field is set. Nothing
    pretends a file was hashed.
    """
    entries = read_log(path)
    existing = {e.get("evidence_id") for e in entries}
    if evidence_id is None:
        evidence_id = "EV-%03d" % (len({e["evidence_id"] for e in entries}) + 1)
    if evidence_id in existing:
        raise CustodyError("evidence id already used: %s" % evidence_id)
    fields = {
        "action": "add",
        "evidence_id": evidence_id,
        "filename": os.path.basename(filename),
        "sha256": "",
        "size_bytes": 0,
        "actor": actor,
        "from": "",
        "to": actor,
        "reason": reason,
    }
    if case_id:
        fields["case_id"] = case_id
        fields["prev_exhibit_hash"] = GENESIS
    merged = dict(extra_fields or {})
    merged["no_file"] = "true"
    fields["fields"] = dict(sorted(merged.items()))
    return _append(path, fields, timestamp, sign_with)


def handover(path, evidence_id, from_person, to_person, reason, file_path=None, timestamp=None,
             extra_fields=None, case_id=None, sign_with=None):
    entries = read_log(path)
    adds = [e for e in entries if e.get("evidence_id") == evidence_id and e.get("action") == "add"]
    if not adds:
        raise CustodyError("unknown evidence id: %s" % evidence_id)
    holder = current_holder(entries, evidence_id)
    if from_person != holder:
        raise CustodyError("%s is held by %s, not %s" % (evidence_id, holder, from_person))
    base = adds[0]
    sha = base["sha256"]
    if file_path is not None:
        if not os.path.isfile(file_path):
            raise CustodyError("file not found: %s" % file_path)
        sha = sha256_file(file_path)
        if sha != base["sha256"]:
            raise CustodyError(
                "hash of %s does not match the hash recorded when %s was added" % (file_path, evidence_id)
            )
    fields = {
        "action": "handover",
        "evidence_id": evidence_id,
        "filename": base["filename"],
        "sha256": sha,
        "size_bytes": base["size_bytes"],
        "actor": from_person,
        "from": from_person,
        "to": to_person,
        "reason": reason,
        "rehashed": file_path is not None,
    }
    case = case_id or case_of(entries, evidence_id)
    if case:
        fields["case_id"] = case
        fields["prev_exhibit_hash"] = exhibit_prev(entries, evidence_id)
    if extra_fields:
        fields["fields"] = dict(sorted(extra_fields.items()))
    return _append(path, fields, timestamp, sign_with)


def current_holder(entries, evidence_id):
    holder = None
    for e in entries:
        if e.get("evidence_id") == evidence_id:
            holder = e["to"]
    return holder


def verify_chain(entries, expected_head=None, keys=None, require_signatures=False):
    """Return a list of problem strings (empty list means the chain is intact)."""
    problems = []
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        if e.get("index") != i:
            problems.append("entry %d: index is %r, expected %d" % (i, e.get("index"), i))
        if e.get("prev_hash") != prev:
            problems.append("entry %d: prev_hash does not match the previous entry" % i)
        if e.get("entry_hash") != compute_entry_hash(e):
            problems.append("entry %d: contents do not match entry_hash (edited?)" % i)
        prev = e.get("entry_hash")
    last = {}
    for i, e in enumerate(entries, 1):
        eid = e.get("evidence_id")
        if "prev_exhibit_hash" in e:
            want = last.get(eid, GENESIS)
            if e["prev_exhibit_hash"] != want:
                problems.append(
                    "entry %d: prev_exhibit_hash does not match the previous entry for %s" % (i, eid))
        if eid is not None:
            last[eid] = e.get("entry_hash")
    if keys is not None or require_signatures:
        from .signing import check_entry
        for e in entries:
            if "signature" in e:
                if keys is not None:
                    problems.extend(check_entry(e, keys))
            elif require_signatures:
                problems.append("entry %s: not signed (signatures were required)" % e.get("index"))
    if expected_head is not None and head_hash(entries) != expected_head:
        problems.append("head hash %s does not match the expected head %s (entries removed or replaced?)" % (head_hash(entries), expected_head))
    return problems


def verify_exhibit(entries, evidence_id, keys=None, require_signatures=False):
    """Verify one exhibit's own chain, without needing the rest of the log.

    Checks each entry's hash, the prev_exhibit_hash links between the entries
    recorded for that exhibit, and the signatures when public keys are given.
    Without the signature check, someone who rewrote an exhibit and recomputed
    every hash would still get a clean result here.
    """
    rows = [e for e in entries if e.get("evidence_id") == evidence_id]
    problems = []
    if not rows:
        return ["unknown evidence id: %s" % evidence_id]
    prev = GENESIS
    for n, e in enumerate(rows, 1):
        if e.get("entry_hash") != compute_entry_hash(e):
            problems.append("%s entry %d: contents do not match entry_hash (edited?)" % (evidence_id, n))
        if "prev_exhibit_hash" in e:
            # Only entries written under a case carry this link. An entry
            # without one is covered by entry_hash alone, so deleting the link
            # still shows up as a changed entry rather than a clean pass.
            if e.get("prev_exhibit_hash") != prev:
                problems.append("%s entry %d: prev_exhibit_hash does not match the previous entry"
                                % (evidence_id, n))
        prev = e.get("entry_hash")
    if keys is not None or require_signatures:
        from .signing import check_entry
        for e in rows:
            if "signature" in e:
                if keys is not None:
                    problems.extend(check_entry(e, keys))
            elif require_signatures:
                problems.append("%s entry %s: not signed (signatures were required)"
                                % (evidence_id, e.get("index")))
    return problems


def cases(entries):
    """Case id -> list of evidence ids, in the order they appear."""
    out = {}
    for e in entries:
        case = e.get("case_id")
        if not case:
            continue
        out.setdefault(case, [])
        eid = e.get("evidence_id")
        if eid and eid not in out[case]:
            out[case].append(eid)
    return out


def files_by_name(base_dir):
    """Map every file name below base_dir to the paths that carry it."""
    found = {}
    for root, _dirs, files in os.walk(base_dir):
        for name in files:
            found.setdefault(name, []).append(os.path.join(root, name))
    return found


def check_files(entries, base_dir):
    """Re-hash files that exist in base_dir and compare with the recorded hash.

    A file is looked for at base_dir/filename first, then anywhere below
    base_dir by its name, because evidence is usually filed in a folder per
    case. A name that appears in more than one place is reported instead of
    being guessed at, since the wrong file would be a false "changed" verdict.

    Returns (problems, checked, missing)."""
    problems, checked, missing = [], [], []
    seen = {}
    for e in entries:
        if e.get("action") == "add":
            seen[e["evidence_id"]] = e
    index = None
    for eid, e in seen.items():
        if not e.get("sha256"):
            continue
        p = os.path.join(base_dir, e["filename"])
        if not os.path.isfile(p):
            if index is None:
                index = files_by_name(base_dir)
            name = os.path.basename(e["filename"].replace("\\", "/"))
            hits = index.get(name, [])
            if len(hits) == 1:
                p = hits[0]
            elif len(hits) > 1:
                problems.append(
                    "%s (%s): the same file name is in %d places under %s (%s), so it was not "
                    "checked; pass the folder that holds it"
                    % (eid, e["filename"], len(hits), base_dir,
                       ", ".join(sorted(os.path.relpath(h, base_dir).replace("\\", "/") for h in hits)[:5])))
                continue
            else:
                missing.append(eid)
                continue
        checked.append(eid)
        if sha256_file(p) != e["sha256"]:
            problems.append("%s (%s): file hash differs from the hash recorded when it was added" % (eid, e["filename"]))
    return problems, checked, missing
