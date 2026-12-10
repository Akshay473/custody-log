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
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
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
                entries.append(json.loads(line))
            except ValueError:
                raise CustodyError("line %d is not valid JSON" % n)
    return entries


def init_log(path):
    if os.path.exists(path):
        raise CustodyError("log already exists: %s" % path)
    open(path, "w", encoding="utf-8").close()


def head_hash(entries):
    return entries[-1]["entry_hash"] if entries else GENESIS


def _append(path, fields, timestamp=None):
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
    entry["entry_hash"] = compute_entry_hash(entry)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def add_evidence(path, file_path, actor, reason, evidence_id=None, timestamp=None, extra_fields=None):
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
    if extra_fields:
        fields["fields"] = dict(sorted(extra_fields.items()))
    return _append(path, fields, timestamp)


def handover(path, evidence_id, from_person, to_person, reason, file_path=None, timestamp=None, extra_fields=None):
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
    if extra_fields:
        fields["fields"] = dict(sorted(extra_fields.items()))
    return _append(path, fields, timestamp)


def current_holder(entries, evidence_id):
    holder = None
    for e in entries:
        if e.get("evidence_id") == evidence_id:
            holder = e["to"]
    return holder


def verify_chain(entries, expected_head=None):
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
    if expected_head is not None and head_hash(entries) != expected_head:
        problems.append("head hash %s does not match the expected head %s (entries removed or replaced?)" % (head_hash(entries), expected_head))
    return problems


def check_files(entries, base_dir):
    """Re-hash files that exist in base_dir and compare with the recorded hash.

    Returns (problems, checked, missing)."""
    problems, checked, missing = [], [], []
    seen = {}
    for e in entries:
        if e.get("action") == "add":
            seen[e["evidence_id"]] = e
    for eid, e in seen.items():
        p = os.path.join(base_dir, e["filename"])
        if not os.path.isfile(p):
            missing.append(eid)
            continue
        checked.append(eid)
        if sha256_file(p) != e["sha256"]:
            problems.append("%s (%s): file hash differs from the hash recorded when it was added" % (eid, e["filename"]))
    return problems, checked, missing
