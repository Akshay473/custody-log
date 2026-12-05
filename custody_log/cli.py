import argparse
import os
import sys

from . import __version__, core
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

    h = sub.add_parser("handover", help="record a handover of an item to another person")
    h.add_argument("evidence_id")
    h.add_argument("--from", dest="from_person", required=True)
    h.add_argument("--to", dest="to_person", required=True)
    h.add_argument("--reason", required=True)
    h.add_argument("--file", help="re-hash this file at handover and require it to match")

    sub.add_parser("list", help="print all entries")

    v = sub.add_parser("verify", help="check the hash chain")
    v.add_argument("--head", help="expected head hash (saved earlier) to detect removed entries")
    v.add_argument("--check-files", metavar="DIR", help="also re-hash evidence files found in DIR")

    sub.add_parser("head", help="print the current head hash (save it somewhere separate)")

    r = sub.add_parser("report", help="write a Markdown custody report")
    r.add_argument("--out", help="output file (default: print)")
    r.add_argument("--title", default="Chain of custody report")

    args = p.parse_args(argv)
    try:
        return run(args)
    except core.CustodyError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


def run(args):
    if args.cmd == "init":
        core.init_log(args.log)
        print("created %s" % args.log)
    elif args.cmd == "add":
        e = core.add_evidence(args.log, args.file, args.actor, args.reason, args.evidence_id)
        print("%s added: %s sha256=%s" % (e["evidence_id"], e["filename"], e["sha256"]))
    elif args.cmd == "handover":
        e = core.handover(args.log, args.evidence_id, args.from_person, args.to_person, args.reason, args.file)
        print("%s handed from %s to %s (entry %d)" % (e["evidence_id"], e["from"], e["to"], e["index"]))
    elif args.cmd == "list":
        for e in core.read_log(args.log):
            print("%d %s %s %s %s -> %s %s" % (e["index"], e["timestamp"], e["action"], e["evidence_id"], e["from"] or "-", e["to"], e["reason"]))
    elif args.cmd == "head":
        print(core.head_hash(core.read_log(args.log)))
    elif args.cmd == "verify":
        entries = core.read_log(args.log)
        problems = core.verify_chain(entries, args.head)
        if args.check_files:
            fp, checked, missing = core.check_files(entries, args.check_files)
            problems += fp
            print("files re-hashed: %d, not found in folder: %d" % (len(checked), len(missing)))
        if problems:
            print("FAIL")
            for x in problems:
                print(" - " + x)
            return 1
        print("OK: %d entries, chain intact" % len(entries))
    elif args.cmd == "report":
        text = build_report(core.read_log(args.log), args.title)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(text)
            print("wrote %s" % args.out)
        else:
            print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
