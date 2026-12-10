"""Signed entries.

A person signs an entry with an Ed25519 key of their own. The signature covers
the entry's own hash, which covers the entry's contents, so an edited entry
fails both checks. Public keys live in a small keys file next to the log, so
anyone holding that file can check the signatures without holding anyone's
secret.

Honest limits, also in the README: a valid signature shows the entry was signed
with the key listed under that name, and that the entry has not changed since.
It does not prove the person is who the name says, it does not stop someone
with the key signing as them, and nothing here is a certificate authority. Keep
the secret key file private; this is a small in-project implementation of
Ed25519, not an audited library.
"""
import json
import os

from . import ed25519
from .core import CustodyError

DEFAULT_KEYS = "custody-keys.json"


def load_keys(path):
    """Public keys by name. A missing keys file means no keys."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except ValueError as e:
        raise CustodyError("keys file %s is not valid JSON: %s" % (path, e))
    keys = raw.get("keys") if isinstance(raw, dict) else None
    if not isinstance(keys, dict):
        raise CustodyError("keys file %s needs a \"keys\" object of name to public key" % path)
    out = {}
    for name, value in keys.items():
        try:
            out[name] = bytes.fromhex(value)
        except (TypeError, ValueError):
            raise CustodyError("keys file %s: public key for %s is not hex" % (path, name))
        if len(out[name]) != 32:
            raise CustodyError("keys file %s: public key for %s is not 32 bytes" % (path, name))
    return out


def save_public_key(path, name, public):
    keys = {}
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            try:
                keys = json.load(f).get("keys", {})
            except ValueError:
                raise CustodyError("keys file %s is not valid JSON" % path)
    keys[name] = public.hex()
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"keys": dict(sorted(keys.items()))}, f, indent=2)
        f.write("\n")


def new_key(name, key_path, keys_path):
    if not name or not name.strip():
        raise CustodyError("a key needs a name")
    if os.path.exists(key_path):
        raise CustodyError("key file already exists: %s (choose another path or delete it)" % key_path)
    secret = os.urandom(32)
    public = ed25519.public_key(secret)
    with open(key_path, "w", encoding="utf-8") as f:
        json.dump({"name": name, "secret": secret.hex()}, f)
        f.write("\n")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    save_public_key(keys_path, name, public)
    return public


def load_secret(path):
    """Return (name, secret bytes) from a key file."""
    if not os.path.exists(path):
        raise CustodyError("key file not found: %s" % path)
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except ValueError as e:
        raise CustodyError("key file %s is not valid JSON: %s" % (path, e))
    name = raw.get("name")
    secret_hex = raw.get("secret")
    if not isinstance(name, str) or not name:
        raise CustodyError("key file %s has no name" % path)
    try:
        secret = bytes.fromhex(secret_hex)
    except (TypeError, ValueError):
        raise CustodyError("key file %s: secret is not hex" % path)
    if len(secret) != 32:
        raise CustodyError("key file %s: secret must be 32 bytes of hex" % path)
    return name, secret


def sign_entry(entry, name, secret):
    """Add signed_by and signature to an entry that already has entry_hash."""
    signature = ed25519.sign(secret, bytes.fromhex(entry["entry_hash"]))
    entry["signed_by"] = name
    entry["signature"] = signature.hex()
    return entry


def check_entry(entry, keys):
    """Problems with this entry's signature, given the public keys."""
    if "signature" not in entry:
        return []
    name = entry.get("signed_by")
    if not name:
        return ["entry %s: has a signature but no signed_by name" % entry.get("index")]
    if name not in keys:
        return ["entry %s: signed by %s, but there is no public key for that name"
                % (entry.get("index"), name)]
    try:
        signature = bytes.fromhex(entry["signature"])
    except (TypeError, ValueError):
        return ["entry %s: signature is not hex" % entry.get("index")]
    if not ed25519.verify(keys[name], bytes.fromhex(entry["entry_hash"]), signature):
        return ["entry %s: signature does not match the entry (edited, or signed by another key)"
                % entry.get("index")]
    return []
