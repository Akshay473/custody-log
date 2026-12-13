"""Organisation custody formats ("profiles").

A profile is a plain JSON file that says which extra fields an organisation
needs on its entries, which of those are required, and how the Markdown report
lays out its columns. It never changes hashing: entry_hash is still the
SHA-256 of the entry's canonical JSON, so whatever a profile adds is covered by
the chain like everything else.

Example profile::

    {
      "name": "Example Lab",
      "title": "Chain of custody report - Example Lab format",
      "fields": [
        {"key": "case_number", "label": "Case number", "required_on": ["add"]},
        {"key": "seal_number", "label": "Seal number", "required_on": ["handover"]}
      ],
      "columns": ["index", "timestamp", "action", "from", "to",
                  "case_number", "seal_number", "reason"]
    }
"""
import hashlib
import json
import os
import re

from .core import CustodyError

KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")

ACTIONS = ("add", "handover")

# Keys the log itself owns. A profile field may not reuse one.
BUILTIN_KEYS = (
    "index", "timestamp", "action", "evidence_id", "filename", "sha256",
    "size_bytes", "actor", "from", "to", "reason", "rehashed",
    "prev_hash", "entry_hash", "fields", "case_id", "prev_exhibit_hash",
    "signed_by", "signature",
)

BUILTIN_LABELS = {
    "index": "#",
    "timestamp": "Time (UTC)",
    "action": "Action",
    "evidence_id": "Evidence id",
    "filename": "File",
    "sha256": "SHA-256",
    "size_bytes": "Size (bytes)",
    "actor": "Actor",
    "from": "From",
    "to": "To",
    "reason": "Reason",
    "rehashed": "File re-hashed",
    "case_id": "Case",
    "signed_by": "Signed by",
}

DEFAULT_COLUMNS = ("index", "timestamp", "action", "from", "to", "reason")

SEARCH_DIRS = ("profiles", os.path.join("~", ".custody-log", "profiles"))


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def find_profile(spec):
    """Resolve a profile argument to a file path.

    A path that exists is used as given. Otherwise the name is looked up as
    <name>.json inside each search directory, then as <name> itself.
    """
    if not spec:
        raise CustodyError("no profile given")
    if os.path.isfile(spec):
        return os.path.abspath(spec)
    tried = []
    for d in SEARCH_DIRS:
        d = os.path.expanduser(d)
        for candidate in (os.path.join(d, spec + ".json"), os.path.join(d, spec)):
            tried.append(candidate)
            if os.path.isfile(candidate):
                return os.path.abspath(candidate)
    raise CustodyError(
        "profile not found: %s (looked for a file at %s)" % (spec, ", ".join(tried))
    )


class Profile:
    """A validated organisation format."""

    def __init__(self, name, path, digest, fields, title, columns):
        self.name = name
        self.path = path
        self.sha256 = digest
        self.fields = fields          # list of dicts: key, label, required_on
        self.title = title
        self.columns = list(columns)

    def by_key(self):
        return {f["key"]: f for f in self.fields}

    def field_keys(self):
        return [f["key"] for f in self.fields]

    def required_for(self, action):
        return [f for f in self.fields if action in f["required_on"]]

    def label(self, key):
        f = self.by_key().get(key)
        if f:
            return f["label"]
        return BUILTIN_LABELS.get(key, key.replace("_", " ").capitalize())


def _as_list(value, what):
    if value is None:
        return []
    if not isinstance(value, list):
        raise CustodyError("%s must be a list" % what)
    return value


def load_profile(spec):
    """Load and validate a profile by path or by name."""
    path = find_profile(spec)
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except ValueError as e:
        raise CustodyError("profile %s is not valid JSON: %s" % (path, e))
    if not isinstance(raw, dict):
        raise CustodyError("profile %s must be a JSON object" % path)

    name = raw.get("name") or os.path.splitext(os.path.basename(path))[0]
    if not isinstance(name, str) or not name.strip():
        raise CustodyError("profile %s: name must be a non-empty string" % path)

    fields = []
    seen = set()
    for i, f in enumerate(_as_list(raw.get("fields"), "profile fields"), 1):
        if not isinstance(f, dict):
            raise CustodyError("profile %s: field %d must be an object" % (path, i))
        key = f.get("key")
        if not isinstance(key, str) or not KEY_RE.match(key):
            raise CustodyError(
                "profile %s: field %d needs a key of lowercase letters, digits and underscores (got %r)"
                % (path, i, key)
            )
        if key in BUILTIN_KEYS:
            raise CustodyError(
                "profile %s: field key %r is already a log field; choose another name" % (path, key)
            )
        if key in seen:
            raise CustodyError("profile %s: field key %r is defined twice" % (path, key))
        seen.add(key)
        required_on = _as_list(f.get("required_on", []), "required_on for %s" % key)
        for a in required_on:
            if a not in ACTIONS:
                raise CustodyError(
                    "profile %s: field %s has required_on %r; use %s"
                    % (path, key, a, " or ".join(ACTIONS))
                )
        label = f.get("label") or key.replace("_", " ").capitalize()
        if not isinstance(label, str):
            raise CustodyError("profile %s: field %s label must be text" % (path, key))
        fields.append({"key": key, "label": label, "required_on": list(required_on)})

    title = raw.get("title") or "Chain of custody report"
    if not isinstance(title, str):
        raise CustodyError("profile %s: title must be text" % path)

    columns = _as_list(raw.get("columns"), "profile columns")
    if not columns:
        columns = list(DEFAULT_COLUMNS) + [f["key"] for f in fields]
    known = set(BUILTIN_KEYS) | seen
    for c in columns:
        if c not in known:
            raise CustodyError(
                "profile %s: report column %r is not a log field or a profile field" % (path, c)
            )
    if "index" not in columns:
        columns = ["index"] + list(columns)

    return Profile(name, path, file_sha256(path), fields, title, columns)


def parse_pairs(pairs, profile):
    """Turn ['key=value', ...] into a dict, rejecting keys the profile lacks."""
    values = {}
    known = set(profile.field_keys()) if profile else set()
    for pair in pairs or []:
        if "=" not in pair:
            raise CustodyError("field %r is not key=value" % pair)
        key, value = pair.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not KEY_RE.match(key):
            raise CustodyError("field name %r is not a valid key" % key)
        if key not in known:
            raise CustodyError(
                "field %r is not in profile %s (it defines: %s)"
                % (key, profile.name, ", ".join(profile.field_keys()) or "no fields")
            )
        if key in values:
            raise CustodyError("field %r was given twice" % key)
        if not value:
            raise CustodyError("field %r has an empty value" % key)
        values[key] = value
    return values


def check_required(profile, action, values):
    """Raise if a field the profile requires for this action is missing."""
    missing = [f for f in profile.required_for(action) if not values.get(f["key"])]
    if missing:
        raise CustodyError(
            "profile %s requires %s on %s: %s"
            % (profile.name, "field" if len(missing) == 1 else "fields", action,
               ", ".join("%s (%s)" % (f["label"], f["key"]) for f in missing))
        )
