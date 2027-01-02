# custody-log

A small command line tool that keeps a **tamper-evident chain of custody log** for digital evidence. Python 3.10+, standard library only.

> Built with AI assistance as a learning and portfolio project. It is not a certified forensic tool and has not been independently audited. Do not rely on it for real legal proceedings without your own validation.

## What it does

- `add`: records an evidence file (name, size, SHA-256) and who first holds it. A folder is refused, since there is no file to hash, and a blank `--actor` or `--reason` is refused too, because an entry with no holder says nothing in a custody log.
- `handover`: records a transfer from one person to another, with a reason. Only the current holder can hand an item over. With `--file` it re-hashes the file and refuses if it no longer matches the hash recorded at `add`.
- `verify`: checks the log. Each entry stores the hash of the previous entry, so editing or removing an entry in the middle is reported. `--check-files DIR` also re-hashes evidence files found in `DIR` and names any recorded exhibit whose file is not in that folder; it refuses with a plain message when `DIR` is not a folder, rather than calling every exhibit missing. It looks for each file in `DIR` itself and then anywhere below it by name, so evidence filed in a folder per case is still checked; if the same name sits in two places it says so and checks neither, rather than picking one and calling the other a changed file.
- `head`: prints the current head hash. Save it somewhere separate (a note, an email, a ticket). On a log with no entries it still prints the hash, and says on stderr that this is the empty-log hash rather than the head of anything. `head --exhibit EV-001` prints that exhibit's own head instead, which is the hash to save if you want to catch a removed last entry for one exhibit.
- `report`: writes a Markdown custody report with the full history per item, or the same report as a PDF with `--pdf out.pdf`. Each item in the report carries its own head hash, so a printed report can be checked later against the exhibit it covers.
- `list`: prints all entries, and says so plainly when the log is still empty, so an empty answer is not left looking like a command that did nothing.
- `import`: creates entries from a lab's CSV or XLSX register (see below).
- `key`: makes a signing key for a person, or lists the public keys on file. `--sign keyfile` on `add` and `handover` signs an entry (see below).
- `profile`: shows an organisation's custody format, or lists the ones it can find. `--profile` on `add`, `handover` and `report` switches to that format (see below).

## Quick start

```
python -m custody_log --log case1.jsonl init
python -m custody_log --log case1.jsonl add disk.img --actor "Akshay" --reason "Collected at scene"
python -m custody_log --log case1.jsonl handover EV-001 --from "Akshay" --to "Lab analyst" --reason "Analysis" --file disk.img
python -m custody_log --log case1.jsonl verify --check-files .
python -m custody_log --log case1.jsonl report --out report.md
```

A worked example with made-up data is in `samples/demo/` (`sample-log.jsonl` and the generated `sample-report.md`).

## Organisation formats (profiles)

Every lab prints its own custody form. A profile is a plain JSON file that says which extra fields an organisation needs, which of them are required, and how the report's columns read. Switch format with `--profile`:

```
python -m custody_log --log case1.jsonl add disk.img --actor "Akshay" --reason "Collected at scene" \
  --profile example-lab --field "case_number=CR-12/2026" --field "exhibit_number=P-1" \
  --field "io_name=Inspector R. Rao"
python -m custody_log --log case1.jsonl handover EV-001 --from "Akshay" --to "Lab analyst" \
  --reason "Analysis" --profile example-lab --field "seal_number=SEAL-4471"
python -m custody_log --log case1.jsonl report --profile example-lab --out report.md
```

`--profile` takes a path to a JSON file, or a name looked up at `profiles/<name>.json` (relative to where you run the command) and then `~/.custody-log/profiles/<name>.json`. `custody-log profile <name>` prints a profile's fields and the file it loaded; `custody-log profile` lists the profiles it can find. Two examples ship in `profiles/`, and `samples/profile-demo/` has a log and a report written with one of them.

The shape of a profile:

```json
{
  "name": "Example Lab",
  "title": "Chain of custody report - Example Lab format",
  "fields": [
    {"key": "case_number", "label": "Case number", "required_on": ["add"]},
    {"key": "seal_number", "label": "Seal number", "required_on": ["handover"]}
  ],
  "columns": ["index", "timestamp", "action", "from", "to", "case_number", "seal_number", "reason"]
}
```

- `fields` are extra values recorded on an entry. `key` is lowercase letters, digits and underscores, and cannot reuse a log field name. `required_on` lists `add`, `handover`, or both; a missing required field stops the entry from being written. Leave `required_on` out for an optional field. Values go in with `--field key=value`, repeatable.
- `columns` sets the report's column order. Built-in columns are index, timestamp, action, evidence_id, filename, sha256, size_bytes, actor, from, to, reason and rehashed; any profile field key can be added. A stored field the profile does not list still prints, at the end of the table, so a profile cannot hide what was recorded.
- `title` is optional; without it the report keeps the generic title.

A profile never touches hashing. Field values are stored inside the entry, so they are covered by `entry_hash` like every other value, and `verify` never needs a profile. A log can mix entries written under different profiles; each entry keeps the fields it was given.

Limits: a profile decides which fields are required and how the report reads, not whether the values are true. Nothing checks that a case number exists or that a seal number matches a real seal, and nothing stops someone editing the profile file. The report prints the profile file's own SHA-256, so it can be kept with the report to show which format was used.

## PDF report

`report --pdf out.pdf` writes the report as a PDF as well. The Markdown still goes to `--out` or to the screen, so the two can be written together or the PDF on its own.

The PDF is written by the tool itself with the standard library: base fonts only, no compression, prose wrapped by character count, and tables set in Courier so column widths line up. It carries the same lines and columns as the Markdown, including the case and a profile's columns and labels, so a PDF of one case says which case it covers. It is plain output, not a styled form.

Limits of the PDF: the base fonts cover Latin-1, so a character outside it is written as `?` (the Markdown report keeps the original text); there are no embedded fonts, no logo or letterhead, and nothing in the PDF is signed or sealed beyond the hashes it prints.


## Cases and exhibits

A case has several exhibits, and each exhibit has its own history. `--case` records the case id on each entry:

```
python -m custody_log --log case1.jsonl add disk.img --actor "Akshay" --reason "Collected at scene" --case CR-12/2026
python -m custody_log --log case1.jsonl add phone.img --actor "Akshay" --reason "Collected at scene" --case CR-12/2026
python -m custody_log --log case1.jsonl handover EV-001 --from "Akshay" --to "Lab analyst" --reason "Analysis"
python -m custody_log --log case1.jsonl report --case CR-12/2026 --out report.md
```

A handover without `--case` stays in the case the exhibit was added under; passing `--case` records a different one.

Every case entry also stores `prev_exhibit_hash`, the hash of the previous entry for the same exhibit. That gives each exhibit its own chain inside the case, so one exhibit's history can be checked on its own: `verify --exhibit EV-001`. The whole log is still one chain as before, and `verify` checks both, naming the exhibit when a link is wrong. Save an exhibit's head with `head --exhibit` and pass it back as `verify --exhibit EV-001 --head <hash>` to catch a removed last entry for that exhibit, the same way `--head` works for the whole log. `verify --exhibit` also checks signatures when a public keys file is there, because a rewritten exhibit with every hash recomputed would otherwise look clean on its own. It works on a log written without cases too: an entry carries `prev_exhibit_hash` only when it was recorded under a case, and an entry without it is still covered by `entry_hash`, so removing the link shows up as a changed entry rather than a clean pass.

- `cases` lists the cases in the log with their exhibits, and `list` shows each entry's case in square brackets, so one list can be read across cases.
- `report --case CR-12/2026` prints only that case, and says so plainly when no entry carries that case; `list --case` filters the plain list the same way, and also says so plainly when nothing matches, so an empty answer is not left looking like a command that did nothing.
- Entries added without `--case` keep the old shape exactly (no `case_id`, no `prev_exhibit_hash`), so existing logs verify unchanged and case and non-case entries can sit in the same file.
- `samples/case-demo/` has a two-exhibit case with its report.

Limits: a case is a label in the log, not a separate file, a lock or an access control. Nothing stops two people appending for the same case at once, and nothing checks that a case id is real or follows the organisation's numbering. An exhibit recorded under two case ids shows up under both. Moving an exhibit to another case adds an entry; it does not rewrite the earlier ones.


## Signed entries

A person can sign each entry with a key of their own, so the log shows who recorded it and the entry cannot be changed afterwards without breaking the signature.

```
python -m custody_log key new --name "Akshay" --key akshay.key
python -m custody_log --log case1.jsonl add disk.img --actor "Akshay" --reason "Collected at scene" --sign akshay.key
python -m custody_log --log case1.jsonl handover EV-001 --from "Akshay" --to "Lab analyst" --reason "Analysis" --sign analyst.key
python -m custody_log --log case1.jsonl verify --require-signatures
```

- `key new` writes a secret key file (mode 0600 on POSIX) and adds the matching public key to `custody-keys.json`. `key list` prints the public keys on file. No sample key is committed, on purpose.
- A signed entry records `signed_by`, which sits inside the hashed body, and a `signature` over the entry's own hash.
- `verify` checks every signature it finds when a public keys file is there. It uses `custody-keys.json` in the working directory, or the file given with `--keys`. `--require-signatures` fails if any entry is unsigned, and refuses to run at all when there is no keys file, because "signatures required" with no keys to check them against would only look like a pass.
- Two separate checks catch two different attacks. Editing an entry breaks its hash. Editing an entry and recomputing the hash breaks the signature, which is the attack that needs no secret.
- The report says how many entries are signed and whether the signatures were checked; passing `--keys` makes it check them, and if any signature does not check out the report opens with **BROKEN** rather than **INTACT**, in both the Markdown and the PDF, so a printed report cannot read as intact while a signed entry has been changed.

The signature code is Ed25519 written out in `custody_log/ed25519.py`, following RFC 8032, because the tool has no dependencies. It is checked against the RFC 8032 test vectors in `tests/test_ed25519.py`.

Limits: a valid signature shows the entry was signed with the key listed under that name, and that the entry has not changed since. It does not prove the person is who the name says, it does not stop someone who holds the key from signing as them, and there is no certificate authority, no timestamping and no revocation. Keep the secret key file private: if it leaks, anyone can sign as that name. This Ed25519 code is a small implementation written for this project and checked against the RFC vectors; it is not an audited library, so for anything that matters to a court or a client, sign and verify with a reviewed library.


## Importing an existing register

A lab already has its register in a spreadsheet. `import` turns it into entries instead of retyping them:

```
python -m custody_log --log case1.jsonl import register.csv --dir evidence/
python -m custody_log --log case1.jsonl import register.xlsx --dir evidence/ --sheet 1
```

- Reads `.csv` (comma separated), `.tsv` (tab separated) and `.xlsx`, all with the standard library only. The first row is the header. The old binary `.xls` is not supported.
- Column names are guessed from the usual ones (Exhibit No, Description, Collected by, Case No, Date). `--map field=Column` overrides any of them; the fields are `evidence_id`, `filename`, `actor`, `reason`, `case_id` and `timestamp`.
- Each row becomes an `add` entry. If a file named after the exhibit id is in `--dir`, it is hashed; a lab that stores the file under the id plus an extension (`EV-001.pdf` for a row saying `EV-001`) is handled too, as long as exactly one file carries that id, and two files under the same id are left for a person to sort out rather than guessed at. A row whose file is not there is listed and skipped; `--allow-missing-files` records it anyway, with no hash, and both the entry and the report say "not hashed (recorded from a register, no file)".
- A register with a title or "printed on" line above the header is handled with `--skip-rows N`, which drops the first N non-empty rows.
- `--dry-run` prints what would happen and writes nothing. Duplicate ids inside the register are skipped with a note. An id that is already in the log stops the whole import before anything is written.
- `--sign keyfile` signs the imported entries.
- `samples/register-demo/` has a CSV and an XLSX of the same register, two evidence files, and the log and report they produce.

Limits: the import trusts the register. Names, descriptions and dates are recorded as typed there; nothing checks them, and a date like `09/12/2026` is stored as text, not parsed into a real date. Nothing proves the file in `--dir` is the item the register describes - that holds only if whoever imported it checked. An `.xlsx` cell holding a formula imports the value Excel last saved, so a file that was never opened in Excel can import blanks. Nothing stops importing the same register twice into two different logs.


## Log format

One JSON object per line. A line that is not a JSON object is refused with the line number rather than read as an entry, so a hand-edited or truncated log gives a clear error instead of a traceback. Each line holds: index, UTC timestamp, action, evidence id, filename, SHA-256, size, actor, from, to, reason, `prev_hash`, `entry_hash`. `entry_hash` is the SHA-256 of the entry's canonical JSON (sorted keys, no spaces) without the `entry_hash` field. An entry written under a profile also carries a `fields` object with that profile's values; it is hashed with the rest of the entry like any other key. The first entry's `prev_hash` is 64 zeros.

## Tested

`python -m unittest discover -s tests` runs 174 tests covering: a known SHA-256 value, a correct chain, an edited entry, a removed middle entry, a removed last entry (caught only with a saved head hash), wrong-holder handovers, unknown and duplicate ids, a changed file at handover, refusing to append to a broken log, file re-hash checks (including a file found in a subfolder, a changed file there, and a name that appears twice so nothing is guessed), a report path that cannot be written and a `--check-files` path that is not a folder both being refused with a plain message instead of a traceback, a folder passed to `add`, blank names on `add` and `handover`, the empty-log wording of `list` and `head`, a broken signature stopping the Markdown and PDF reports from calling the log intact, verifying one exhibit on a log written without cases, a deleted exhibit link showing up as a changed entry, and an import finding the file named after the exhibit id with an extension, the report and the CLI exit codes. The profile tests cover loading by name and by path, rejecting a profile field that shadows a log field, required fields on add and on handover only, unknown and empty field values, fields staying covered by the entry hash, verification without a profile, and the report's column order and format line. The PDF tests check the file structure (xref offsets, page count, escaping), the content it carries, a broken chain being reported, profile columns, word wrapping, and characters outside Latin-1. The case tests cover per-exhibit chains, handovers inheriting a case, verifying one exhibit on its own, the case column in Markdown and PDF, and old logs without cases still verifying. The signing tests run the four RFC 8032 Ed25519 vectors and cover key files, signing, the two different tamper checks, unknown signers, a signature from another key, `--require-signatures`, and the report's signature line. The import tests cover CSV and XLSX reading, column guessing and `--map`, dry runs, missing files with and without `--allow-missing-files`, duplicate ids inside the register and already in the log, and signing imported entries. CI is set up to run them on Linux, macOS and Windows with Python 3.10 and 3.12 (see the badge or Actions tab for the current result).

## Limits (honest list)

- A hash chain shows the log was **changed**, not **who** changed it. Anyone who can rewrite the whole file can rebuild a valid chain. Save the head hash somewhere separate and pass it with `verify --head` to catch removed last entries or a rebuilt log.
- Names and timestamps are whatever the person typed and the computer clock said. The tool does not authenticate people: a signature shows which key signed an entry, not who that person really is.
- It records custody of files. It does not collect, image or analyse evidence.
- Single-user, single-file log. No locking for several people writing at once.
- Reports are plain Markdown or plain PDF: no images, no letterhead, no embedded fonts, and the PDF writes characters outside Latin-1 as `?`.

## License

MIT
