import argparse
import os
import sys

from . import __version__, core, importers, profile as profiles, signing
from .pdf import build_pdf
from .report import build_report


def main(argv=None):
    p = argparse.ArgumentParser(prog="custody-log", description="Tamper-evident chain of custody log.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--log", default="custody-log.jsonl", help="log file (default custody-log.jsonl)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="create an empty log")

    a = sub.add_parser("add", help="record a new evidence item (hashes the file)")
    a.add_argument("file")
    a.add_argument("--actor", required=True, help="person adding the item (becomes first holder)")
    a.add_argument("--reason", required=True)
    a.add_argument("--id", dest="evidence_id", help="evidence id (default EV-001, EV-002, ...)")
    a.add_argument("--profile", help="organisation format: a JSON file or a name in profiles/")
    a.add_argument("--field", action="append", metavar="KEY=VALUE",
                   help="extra field required by the profile (repeatable)")
    a.add_argument("--case", dest="case_id", help="case id this exhibit belongs to (e.g. CR-12/2026)")
    a.add_argument("--sign", metavar="KEYFILE", help="sign this entry with a key made by 'key new'")

    h = sub.add_parser("handover", help="record a handover of an item to another person")
    h.add_argument("evidence_id")
    h.add_argument("--from", dest="from_person", required=True)
    h.add_argument("--to", dest="to_person", required=True)
    h.add_argument("--reason", required=True)
    h.add_argument("--file", help="re-hash this file at handover and require it to match")
    h.add_argument("--profile", help="organisation format: a JSON file or a name in profiles/")
    h.add_argument("--field", action="append", metavar="KEY=VALUE",
                   help="extra field required by the profile (repeatable)")
    h.add_argument("--case", dest="case_id",
                   help="case id (default: the case the exhibit was added under)")
    h.add_argument("--sign", metavar="KEYFILE", help="sign this entry with a key made by 'key new'")

    ls = sub.add_parser("list", help="print all entries")
    ls.add_argument("--case", dest="case_id", help="only entries for this case")

    v = sub.add_parser("verify", help="check the hash chain")
    v.add_argument("--head", help="expected head hash (saved earlier) to detect removed entries")
    v.add_argument("--check-files", metavar="DIR", help="also re-hash evidence files found in DIR")
    v.add_argument("--exhibit", help="verify one exhibit's own chain on its own")
    v.add_argument("--keys", metavar="PATH", help="public keys file (default %s)" % signing.DEFAULT_KEYS)
    v.add_argument("--require-signatures", action="store_true",
                   help="fail if any entry is not signed")

    hd = sub.add_parser("head", help="print the current head hash (save it somewhere separate)")
    hd.add_argument("--exhibit", help="print the head of one exhibit's own chain instead")

    r = sub.add_parser("report", help="write a Markdown custody report")
    r.add_argument("--out", help="output file (default: print)")
    r.add_argument("--pdf", metavar="PATH", help="also write the report as a PDF file")
    r.add_argument("--case", dest="case_id", help="only this case")
    r.add_argument("--keys", metavar="PATH", help="check signatures with this public keys file")
    r.add_argument("--title", help="report title (default: the profile's title, or a generic one)")
    r.add_argument("--profile", help="organisation format: a JSON file or a name in profiles/")

    sub.add_parser("cases", help="list the cases in the log and their exhibits")

    im = sub.add_parser("import", help="create entries from a lab register (.csv or .xlsx)")
    im.add_argument("register", help="the register file")
    im.add_argument("--dir", metavar="DIR", help="folder holding the evidence files named in the register")
    im.add_argument("--map", action="append", metavar="FIELD=COLUMN",
                    help="which column holds what (evidence_id, filename, actor, reason, case_id, timestamp)")
    im.add_argument("--actor", help="holder to use when the register has no holder column")
    im.add_argument("--case", dest="case_id", help="case id to use when the register has no case column")
    im.add_argument("--sheet", type=int, default=1, metavar="N", help="worksheet number for .xlsx (default 1)")
    im.add_argument("--skip-rows", type=int, default=0, metavar="N",
                    help="ignore N non-empty rows at the top, for a register with a title row")
    im.add_argument("--allow-missing-files", action="store_true",
                    help="record rows whose file is not in --dir, marked as not hashed")
    im.add_argument("--dry-run", action="store_true", help="show what would be imported and write nothing")
    im.add_argument("--sign", metavar="KEYFILE", help="sign the entries with this key")

    k = sub.add_parser("key", help="make or list the keys used to sign entries")
    ksub = k.add_subparsers(dest="key_cmd", required=True)
    kn = ksub.add_parser("new", help="make a new signing key for a person")
    kn.add_argument("--name", required=True, help="whose key this is (recorded on signed entries)")
    kn.add_argument("--key", required=True, metavar="PATH", help="where to write the secret key file")
    kn.add_argument("--keys", default=signing.DEFAULT_KEYS, metavar="PATH",
                    help="public keys file to add to (default %s)" % signing.DEFAULT_KEYS)
    kl = ksub.add_parser("list", help="list the public keys on file")
    kl.add_argument("--keys", default=signing.DEFAULT_KEYS, metavar="PATH")

    pr = sub.add_parser("profile", help="show an organisation format, or list the ones found")
    pr.add_argument("name", nargs="?", help="profile name or path (omit to list profiles)")

    args = p.parse_args(argv)
    try:
        return run(args)
    except core.CustodyError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


def _require_names(value, flag):
    """Refuse a blank name where the log needs one.

    --actor "" passes argparse's required check and writes an entry whose
    holder is empty, which says nothing in a custody log."""
    if not (value or "").strip():
        raise core.CustodyError("--%s cannot be blank" % flag)


def _write_report(path, data, binary):
    """Write a report, turning an unusable path into the tool's own error.

    A missing folder used to come out as a Python traceback, which reads as a
    bug in the tool rather than as "that folder is not there"."""
    try:
        if binary:
            with open(path, "wb") as f:
                f.write(data)
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(data)
    except OSError as e:
        raise core.CustodyError("cannot write %s: %s" % (path, e.strerror or e))


def _profile(spec):
    return profiles.load_profile(spec) if spec else None


def _keys_path(args):
    path = getattr(args, "keys", None)
    if path:
        return path
    if os.path.exists(signing.DEFAULT_KEYS):
        return signing.DEFAULT_KEYS
    return None


def _signer(args):
    if not getattr(args, "sign", None):
        return None
    return signing.load_secret(args.sign)


def _fields(args, prof, action):
    values = profiles.parse_pairs(getattr(args, "field", None), prof)
    if prof is not None:
        profiles.check_required(prof, action, values)
    return values


def run(args):
    if args.cmd == "init":
        core.init_log(args.log)
        print("created %s" % args.log)
    elif args.cmd == "add":
        prof = _profile(args.profile)
        _require_names(args.actor, "actor")
        _require_names(args.reason, "reason")
        values = _fields(args, prof, "add")
        e = core.add_evidence(args.log, args.file, args.actor, args.reason, args.evidence_id,
                              extra_fields=values, case_id=args.case_id, sign_with=_signer(args))
        print("%s added: %s sha256=%s" % (e["evidence_id"], e["filename"], e["sha256"]))
    elif args.cmd == "handover":
        prof = _profile(args.profile)
        _require_names(args.from_person, "from")
        _require_names(args.to_person, "to")
        _require_names(args.reason, "reason")
        values = _fields(args, prof, "handover")
        e = core.handover(args.log, args.evidence_id, args.from_person, args.to_person, args.reason,
                          args.file, extra_fields=values, case_id=args.case_id, sign_with=_signer(args))
        print("%s handed from %s to %s (entry %d)" % (e["evidence_id"], e["from"], e["to"], e["index"]))
    elif args.cmd == "list":
        entries = core.read_log(args.log)
        if not entries and not args.case_id:
            # An empty list and a command that did nothing look identical.
            print("no entries in this log yet")
            return 0
        if args.case_id:
            entries = [e for e in entries if e.get("case_id") == args.case_id]
            if not entries:
                # An empty list looks the same as a command that did nothing, so
                # say it plainly, the way report --case does.
                raise core.CustodyError("no entries for case %s" % args.case_id)
        show_case = any(e.get("case_id") for e in entries)
        for e in entries:
            extra = ""
            if e.get("fields"):
                extra = " " + " ".join("%s=%s" % (k, e["fields"][k]) for k in sorted(e["fields"]))
            case = (" [%s]" % e["case_id"]) if (show_case and e.get("case_id")) else ""
            print("%d %s %s %s%s %s -> %s %s%s" % (e["index"], e["timestamp"], e["action"],
                                                   e["evidence_id"], case, e["from"] or "-", e["to"],
                                                   e["reason"], extra))
    elif args.cmd == "head":
        entries = core.read_log(args.log)
        if not entries and not args.exhibit:
            print("note: this log has no entries yet, so this is the empty-log hash, "
                  "not the head of anything", file=sys.stderr)
        if args.exhibit:
            print(core.exhibit_head(entries, args.exhibit))
        else:
            print(core.head_hash(entries))
    elif args.cmd == "verify":
        entries = core.read_log(args.log)
        if args.exhibit:
            ex_keys = None
            ex_path = _keys_path(args)
            if args.require_signatures and not ex_path:
                raise core.CustodyError(
                    "signatures cannot be required without a public keys file: pass --keys, "
                    "or make one with 'key new' (it writes %s)" % signing.DEFAULT_KEYS)
            if ex_path:
                ex_keys = signing.load_keys(ex_path)
            problems = core.verify_exhibit(entries, args.exhibit, keys=ex_keys,
                                           require_signatures=args.require_signatures)
            if args.head:
                actual = core.exhibit_head(entries, args.exhibit)
                if actual != args.head:
                    problems.append("%s head hash %s does not match the expected head %s "
                                    "(entries removed or replaced?)" % (args.exhibit, actual, args.head))
            if problems:
                print("FAIL")
                for x in problems:
                    print(" - " + x)
                return 1
            print("OK: %s chain intact on its own" % args.exhibit)
            return 0
        keys = None
        keys_path = _keys_path(args)
        if args.require_signatures and not keys_path:
            raise core.CustodyError(
                "signatures cannot be required without a public keys file: pass --keys, "
                "or make one with 'key new' (it writes %s)" % signing.DEFAULT_KEYS)
        if keys_path:
            keys = signing.load_keys(keys_path)
        problems = core.verify_chain(entries, args.head, keys=keys,
                                     require_signatures=args.require_signatures)
        if args.check_files:
            if not os.path.isdir(args.check_files):
                # Every file would come back "not found", which reads as missing
                # evidence when the folder is simply wrong.
                raise core.CustodyError("--check-files needs a folder, and %s is not one"
                                        % args.check_files)
            fp, checked, missing = core.check_files(entries, args.check_files)
            problems += fp
            line = "files re-hashed: %d, not found in folder: %d" % (len(checked), len(missing))
            if missing:
                line += " (%s)" % ", ".join(missing)
            print(line)
        if problems:
            print("FAIL")
            for x in problems:
                print(" - " + x)
            return 1
        print("OK: %d entries, chain intact" % len(entries))
    elif args.cmd == "report":
        prof = _profile(args.profile)
        entries = core.read_log(args.log)
        if args.case_id:
            entries = [e for e in entries if e.get("case_id") == args.case_id]
            if not entries:
                raise core.CustodyError("no entries for case %s" % args.case_id)
        report_keys = None
        keys_path = _keys_path(args)
        if keys_path:
            report_keys = signing.load_keys(keys_path)
        text = build_report(entries, args.title, prof, report_keys)
        if args.pdf:
            _write_report(args.pdf, build_pdf(entries, args.title, prof, report_keys), True)
            print("wrote %s" % args.pdf)
        if args.out:
            _write_report(args.out, text, False)
            print("wrote %s" % args.out)
        else:
            print(text, end="")
    elif args.cmd == "import":
        if args.skip_rows < 0:
            raise core.CustodyError("--skip-rows cannot be negative")
        headers, rows = importers.read_register(args.register, args.sheet - 1, args.skip_rows)
        mapping = importers.guess_mapping(headers)
        mapping.update(importers.parse_mapping(args.map))
        plans, skipped, _problems = importers.plan(headers, rows, mapping, args.dir, args.actor, args.case_id)
        signer = _signer(args)
        existing = {e.get("evidence_id") for e in core.read_log(args.log)}
        clashes = [p["evidence_id"] for p in plans if p["evidence_id"] in existing]
        if clashes:
            raise core.CustodyError(
                "these exhibit ids are already in the log: %s (nothing was imported)"
                % ", ".join(clashes[:10]))
        hashed = [p for p in plans if p["path"]]
        unhashed = [p for p in plans if not p["path"]]
        if args.dry_run:
            print("would import %d entries: %d with a file hashed, %d without a file"
                  % (len(plans), len(hashed), len(unhashed)))
        else:
            for p in hashed:
                core.add_evidence(args.log, p["path"], p["actor"], p["reason"], p["evidence_id"],
                                  case_id=p["case_id"], sign_with=signer, timestamp=p["timestamp"] or None)
            if args.allow_missing_files:
                for p in unhashed:
                    core.add_record(args.log, p["filename"], p["actor"], p["reason"], p["evidence_id"],
                                    case_id=p["case_id"], sign_with=signer, timestamp=p["timestamp"] or None)
            print("imported %d entries: %d with a file hashed, %d without a file"
                  % (len(hashed) + (len(unhashed) if args.allow_missing_files else 0),
                     len(hashed), len(unhashed) if args.allow_missing_files else 0))
        if unhashed and not args.allow_missing_files:
            print("not imported, no file found in %s: %d rows (%s)"
                  % (args.dir or "the evidence folder", len(unhashed),
                     ", ".join(p["evidence_id"] for p in unhashed[:10])
                     + (", ..." if len(unhashed) > 10 else "")))
            print("pass --allow-missing-files to record them anyway, marked as not hashed")
        for n, why in skipped:
            print("skipped row %d: %s" % (n, why))
    elif args.cmd == "key":
        if args.key_cmd == "new":
            public = signing.new_key(args.name, args.key, args.keys)
            print("made key for %s" % args.name)
            print("secret: %s (keep this private)" % args.key)
            print("public: %s" % public.hex())
            print("public keys file: %s" % args.keys)
        else:
            keys = signing.load_keys(args.keys)
            if not keys:
                print("no public keys in %s" % args.keys)
            for name in sorted(keys):
                print("%s %s" % (name, keys[name].hex()))
    elif args.cmd == "cases":
        entries = core.read_log(args.log)
        found = core.cases(entries)
        if not found:
            print("no cases in this log (entries were added without --case)")
        for case in found:
            exhibits = found[case]
            print("%s: %d exhibit%s (%s)" % (case, len(exhibits),
                                             "" if len(exhibits) == 1 else "s",
                                             ", ".join(exhibits)))
    elif args.cmd == "profile":
        if args.name:
            prof = profiles.load_profile(args.name)
            print("name: %s" % prof.name)
            print("file: %s" % prof.path)
            print("sha256: %s" % prof.sha256)
            print("title: %s" % prof.title)
            print("columns: %s" % ", ".join(prof.columns))
            if prof.fields:
                print("fields:")
                for f in prof.fields:
                    req = ", ".join(f["required_on"]) or "optional"
                    print("  %s (%s) - required on: %s" % (f["key"], f["label"], req))
            else:
                print("fields: none")
        else:
            found = []
            for d in profiles.SEARCH_DIRS:
                d = os.path.expanduser(d)
                if os.path.isdir(d):
                    for name in sorted(os.listdir(d)):
                        if name.endswith(".json"):
                            found.append(os.path.join(d, name))
            if not found:
                print("no profiles found (looked in %s)" % ", ".join(
                    os.path.expanduser(d) for d in profiles.SEARCH_DIRS))
            else:
                for path in found:
                    try:
                        prof = profiles.load_profile(path)
                    except core.CustodyError as e:
                        print("%s (invalid: %s)" % (path, e))
                        continue
                    print("%s - %s" % (prof.name, path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
