# custody-log

A small command line tool that keeps a **tamper-evident chain of custody log** for digital evidence. Python 3.10+, standard library only.

> Built with AI assistance as a learning and portfolio project. It is not a certified forensic tool and has not been independently audited. Do not rely on it for real legal proceedings without your own validation.

## What it does

- `add`: records an evidence file (name, size, SHA-256) and who first holds it.
- `handover`: records a transfer from one person to another, with a reason. Only the current holder can hand an item over. With `--file` it re-hashes the file and refuses if it no longer matches the hash recorded at `add`.
- `verify`: checks the log. Each entry stores the hash of the previous entry, so editing or removing an entry in the middle is reported. `--check-files DIR` also re-hashes evidence files found in `DIR`.
- `head`: prints the current head hash. Save it somewhere separate (a note, an email, a ticket).
- `report`: writes a Markdown custody report with the full history per item.
- `list`: prints all entries.

## Quick start

```
python -m custody_log --log case1.jsonl init
python -m custody_log --log case1.jsonl add disk.img --actor "Akshay" --reason "Collected at scene"
python -m custody_log --log case1.jsonl handover EV-001 --from "Akshay" --to "Lab analyst" --reason "Analysis" --file disk.img
python -m custody_log --log case1.jsonl verify --check-files .
python -m custody_log --log case1.jsonl report --out report.md
```

A worked example with made-up data is in `samples/demo/` (`sample-log.jsonl` and the generated `sample-report.md`).

## Log format

One JSON object per line: index, UTC timestamp, action, evidence id, filename, SHA-256, size, actor, from, to, reason, `prev_hash`, `entry_hash`. `entry_hash` is the SHA-256 of the entry's canonical JSON (sorted keys, no spaces) without the `entry_hash` field. The first entry's `prev_hash` is 64 zeros.

## Tested

`python -m unittest discover -s tests` runs 15 tests covering: a known SHA-256 value, a correct chain, an edited entry, a removed middle entry, a removed last entry (caught only with a saved head hash), wrong-holder handovers, unknown and duplicate ids, a changed file at handover, refusing to append to a broken log, file re-hash checks, the report and the CLI exit codes. CI is set up to run them on Linux, macOS and Windows with Python 3.10 and 3.12 (see the badge or Actions tab for the current result).

## Limits (honest list)

- A hash chain shows the log was **changed**, not **who** changed it. Anyone who can rewrite the whole file can rebuild a valid chain. Save the head hash somewhere separate and pass it with `verify --head` to catch removed last entries or a rebuilt log.
- Names and timestamps are whatever the person typed and the computer clock said. The tool does not authenticate people and does not sign entries.
- It records custody of files. It does not collect, image or analyse evidence.
- Single-user, single-file log. No locking for several people writing at once.
- Reports are Markdown only (no PDF export).

## License

MIT
