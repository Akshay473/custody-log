import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from custody_log import core
from custody_log.cli import main
from custody_log.report import build_report


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.log = os.path.join(self.d, "log.jsonl")
        self.f = os.path.join(self.d, "disk.img")
        with open(self.f, "wb") as fh:
            fh.write(b"evidence bytes")
        core.init_log(self.log)

    def lines(self):
        with open(self.log) as fh:
            return fh.read().splitlines()


class TestCore(Base):
    def test_sha256_matches_known_value(self):
        # sha256 of b"abc"
        p = os.path.join(self.d, "abc")
        with open(p, "wb") as _f:
            _f.write(b"abc")
        self.assertEqual(core.sha256_file(p), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_add_and_chain_ok(self):
        e = core.add_evidence(self.log, self.f, "Akshay", "seized")
        self.assertEqual(e["evidence_id"], "EV-001")
        self.assertEqual(e["prev_hash"], core.GENESIS)
        core.handover(self.log, "EV-001", "Akshay", "Lab", "analysis", self.f)
        entries = core.read_log(self.log)
        self.assertEqual(core.verify_chain(entries), [])
        self.assertEqual(entries[1]["prev_hash"], entries[0]["entry_hash"])

    def test_edit_detected(self):
        core.add_evidence(self.log, self.f, "Akshay", "seized")
        core.handover(self.log, "EV-001", "Akshay", "Lab", "analysis")
        ls = self.lines()
        e = json.loads(ls[0]); e["actor"] = "Someone else"
        ls[0] = json.dumps(e, sort_keys=True)
        with open(self.log, "w") as _f:
            _f.write("\n".join(ls) + "\n")
        problems = core.verify_chain(core.read_log(self.log))
        self.assertTrue(any("edited" in p for p in problems))

    def test_middle_removal_detected(self):
        core.add_evidence(self.log, self.f, "A", "r")
        core.handover(self.log, "EV-001", "A", "B", "r")
        core.handover(self.log, "EV-001", "B", "C", "r")
        ls = self.lines()
        del ls[1]
        with open(self.log, "w") as _f:
            _f.write("\n".join(ls) + "\n")
        self.assertTrue(core.verify_chain(core.read_log(self.log)))

    def test_tail_removal_needs_saved_head(self):
        core.add_evidence(self.log, self.f, "A", "r")
        core.handover(self.log, "EV-001", "A", "B", "r")
        saved = core.head_hash(core.read_log(self.log))
        ls = self.lines()[:1]
        with open(self.log, "w") as _f:
            _f.write("\n".join(ls) + "\n")
        entries = core.read_log(self.log)
        self.assertEqual(core.verify_chain(entries), [])  # known limit
        self.assertTrue(core.verify_chain(entries, saved))  # caught with saved head

    def test_wrong_holder_rejected(self):
        core.add_evidence(self.log, self.f, "A", "r")
        with self.assertRaises(core.CustodyError):
            core.handover(self.log, "EV-001", "Z", "B", "r")

    def test_unknown_id_and_duplicate_id(self):
        with self.assertRaises(core.CustodyError):
            core.handover(self.log, "EV-009", "A", "B", "r")
        core.add_evidence(self.log, self.f, "A", "r", "X1")
        with self.assertRaises(core.CustodyError):
            core.add_evidence(self.log, self.f, "A", "r", "X1")

    def test_handover_rehash_mismatch(self):
        core.add_evidence(self.log, self.f, "A", "r")
        with open(self.f, "ab") as _f:
            _f.write(b"tampered")
        with self.assertRaises(core.CustodyError):
            core.handover(self.log, "EV-001", "A", "B", "r", self.f)

    def test_append_refused_on_broken_log(self):
        core.add_evidence(self.log, self.f, "A", "r")
        ls = self.lines()
        e = json.loads(ls[0]); e["reason"] = "x"
        with open(self.log, "w") as _f:
            _f.write(json.dumps(e, sort_keys=True) + "\n")
        with self.assertRaises(core.CustodyError):
            core.handover(self.log, "EV-001", "A", "B", "r")

    def test_check_files(self):
        core.add_evidence(self.log, self.f, "A", "r")
        entries = core.read_log(self.log)
        self.assertEqual(core.check_files(entries, self.d)[0], [])
        with open(self.f, "ab") as _f:
            _f.write(b"x")
        self.assertEqual(len(core.check_files(entries, self.d)[0]), 1)
        os.remove(self.f)
        self.assertEqual(core.check_files(entries, self.d)[2], ["EV-001"])

    def test_check_files_finds_a_file_in_a_subfolder(self):
        core.add_evidence(self.log, self.f, "A", "r")
        sub = os.path.join(self.d, "case-12")
        os.makedirs(sub)
        os.rename(self.f, os.path.join(sub, "disk.img"))
        problems, checked, missing = core.check_files(core.read_log(self.log), self.d)
        self.assertEqual(problems, [])
        self.assertEqual(checked, ["EV-001"])
        self.assertEqual(missing, [])

    def test_check_files_still_catches_a_changed_file_in_a_subfolder(self):
        core.add_evidence(self.log, self.f, "A", "r")
        sub = os.path.join(self.d, "case-12")
        os.makedirs(sub)
        os.rename(self.f, os.path.join(sub, "disk.img"))
        with open(os.path.join(sub, "disk.img"), "ab") as _f:
            _f.write(b"x")
        problems, checked, missing = core.check_files(core.read_log(self.log), self.d)
        self.assertEqual(len(problems), 1)
        self.assertIn("differs from the hash recorded", problems[0])
        self.assertEqual(missing, [])

    def test_check_files_refuses_to_guess_between_two_files_of_the_same_name(self):
        core.add_evidence(self.log, self.f, "A", "r")
        for name in ("case-12", "case-13"):
            os.makedirs(os.path.join(self.d, name))
            shutil.copy(self.f, os.path.join(self.d, name, "disk.img"))
        os.remove(self.f)
        problems, checked, missing = core.check_files(core.read_log(self.log), self.d)
        self.assertEqual(checked, [])
        self.assertEqual(missing, [])
        self.assertEqual(len(problems), 1)
        self.assertIn("the same file name is in 2 places", problems[0])
        self.assertIn("case-12/disk.img", problems[0])

    def test_check_files_reports_a_file_that_is_nowhere(self):
        core.add_evidence(self.log, self.f, "A", "r")
        os.remove(self.f)
        problems, checked, missing = core.check_files(core.read_log(self.log), self.d)
        self.assertEqual(problems, [])
        self.assertEqual(checked, [])
        self.assertEqual(missing, ["EV-001"])

    def test_report_to_a_folder_that_does_not_exist_is_a_clear_error(self):
        core.add_evidence(self.log, self.f, "A", "r")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--log", self.log, "report", "--out", os.path.join(self.d, "nodir", "r.md")])
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_pdf_to_a_folder_that_does_not_exist_is_a_clear_error(self):
        core.add_evidence(self.log, self.f, "A", "r")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--log", self.log, "report", "--pdf", os.path.join(self.d, "nodir", "r.pdf")])
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_check_files_on_a_file_is_a_clear_error(self):
        core.add_evidence(self.log, self.f, "A", "r")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--log", self.log, "verify", "--check-files", self.f])
        self.assertEqual(code, 2)
        self.assertIn("--check-files needs a folder", err.getvalue())

    def test_check_files_on_a_folder_that_does_not_exist_is_a_clear_error(self):
        core.add_evidence(self.log, self.f, "A", "r")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--log", self.log, "verify", "--check-files", os.path.join(self.d, "nope")])
        self.assertEqual(code, 2)
        self.assertIn("--check-files needs a folder", err.getvalue())

    def test_add_refuses_a_folder(self):
        sub = os.path.join(self.d, "case-12")
        os.makedirs(sub)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--log", self.log, "add", sub, "--actor", "A", "--reason", "r"])
        self.assertEqual(code, 2)
        self.assertIn("is a folder, not a file to record", err.getvalue())
        self.assertEqual(core.read_log(self.log), [])

    def test_add_refuses_a_blank_actor(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--log", self.log, "add", self.f, "--actor", "   ", "--reason", "r"])
        self.assertEqual(code, 2)
        self.assertIn("--actor cannot be blank", err.getvalue())
        self.assertEqual(core.read_log(self.log), [])

    def test_add_refuses_a_blank_reason(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", ""])
        self.assertEqual(code, 2)
        self.assertIn("--reason cannot be blank", err.getvalue())

    def test_handover_refuses_a_blank_recipient(self):
        core.add_evidence(self.log, self.f, "A", "r")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--log", self.log, "handover", "EV-001", "--from", "A", "--to", " ", "--reason", "r"])
        self.assertEqual(code, 2)
        self.assertIn("--to cannot be blank", err.getvalue())
        self.assertEqual(len(core.read_log(self.log)), 1)

    def test_list_on_an_empty_log_says_so(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["--log", self.log, "list"])
        self.assertEqual(code, 0)
        self.assertIn("no entries in this log yet", out.getvalue())

    def test_head_on_an_empty_log_still_prints_the_hash_but_says_what_it_is(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--log", self.log, "head"])
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue().strip(), core.GENESIS)
        self.assertIn("empty-log hash", err.getvalue())

    def test_head_on_a_log_with_entries_prints_no_note(self):
        core.add_evidence(self.log, self.f, "A", "r")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            main(["--log", self.log, "head"])
        self.assertNotIn("empty-log hash", err.getvalue())

    def test_a_broken_signature_stops_the_report_calling_the_log_intact(self):
        from custody_log import signing
        from custody_log.core import compute_entry_hash
        secret, keys = os.path.join(self.d, "ak.key"), os.path.join(self.d, "keys.json")
        signing.new_key("Akshay", secret, keys)
        core.add_evidence(self.log, self.f, "Akshay", "r", sign_with=signing.load_secret(secret))
        self.assertIn("INTACT", build_report(core.read_log(self.log), keys=signing.load_keys(keys)))
        lines = open(self.log).read().splitlines()
        e = json.loads(lines[0]); e["reason"] = "changed"; e.pop("entry_hash", None)
        e["entry_hash"] = compute_entry_hash(e)
        open(self.log, "w").write(json.dumps(e, sort_keys=True) + "\n")
        text = build_report(core.read_log(self.log), keys=signing.load_keys(keys))
        self.assertIn("Log integrity: **BROKEN**", text)
        self.assertIn("signature does not match", text)

    def test_the_pdf_also_stops_calling_it_intact(self):
        from custody_log import signing
        from custody_log.core import compute_entry_hash
        from custody_log.pdf import build_pdf
        secret, keys = os.path.join(self.d, "ak.key"), os.path.join(self.d, "keys.json")
        signing.new_key("Akshay", secret, keys)
        core.add_evidence(self.log, self.f, "Akshay", "r", sign_with=signing.load_secret(secret))
        self.assertIn(b"Log integrity: INTACT", build_pdf(core.read_log(self.log), keys=signing.load_keys(keys)))
        lines = open(self.log).read().splitlines()
        e = json.loads(lines[0]); e["reason"] = "changed"; e.pop("entry_hash", None)
        e["entry_hash"] = compute_entry_hash(e)
        open(self.log, "w").write(json.dumps(e, sort_keys=True) + "\n")
        self.assertIn(b"Log integrity: BROKEN", build_pdf(core.read_log(self.log), keys=signing.load_keys(keys)))

    def test_missing_log(self):
        with self.assertRaises(core.CustodyError):
            core.read_log(os.path.join(self.d, "nope"))


class TestReportAndCli(Base):
    def test_report_contents(self):
        core.add_evidence(self.log, self.f, "A", "seized | disk")
        core.handover(self.log, "EV-001", "A", "B", "analysis")
        text = build_report(core.read_log(self.log))
        self.assertIn("INTACT", text)
        self.assertIn("EV-001: disk.img", text)
        self.assertIn("Current holder: B", text)
        self.assertNotIn("seized | disk", text)  # pipe escaped for the table

    def test_report_flags_broken(self):
        core.add_evidence(self.log, self.f, "A", "r")
        e = json.loads(self.lines()[0]); e["to"] = "X"
        with open(self.log, "w") as _f:
            _f.write(json.dumps(e, sort_keys=True) + "\n")
        self.assertIn("BROKEN", build_report(core.read_log(self.log)))

    def test_cli_flow(self):
        log2 = os.path.join(self.d, "c.jsonl")
        self.assertEqual(main(["--log", log2, "init"]), 0)
        self.assertEqual(main(["--log", log2, "add", self.f, "--actor", "A", "--reason", "r"]), 0)
        self.assertEqual(main(["--log", log2, "handover", "EV-001", "--from", "A", "--to", "B", "--reason", "r"]), 0)
        self.assertEqual(main(["--log", log2, "verify", "--check-files", self.d]), 0)
        out = os.path.join(self.d, "r.md")
        self.assertEqual(main(["--log", log2, "report", "--out", out]), 0)
        self.assertTrue(os.path.getsize(out) > 0)
        with open(log2, "a") as _f:
            _f.write("garbage\n")
        self.assertEqual(main(["--log", log2, "verify"]), 2)

    def test_cli_verify_fail_exit_code(self):
        log2 = os.path.join(self.d, "c.jsonl")
        main(["--log", log2, "init"])
        main(["--log", log2, "add", self.f, "--actor", "A", "--reason", "r"])
        e = json.loads(open(log2).read().splitlines()[0]); e["actor"] = "Z"
        with open(log2, "w") as _f:
            _f.write(json.dumps(e, sort_keys=True) + "\n")
        self.assertEqual(main(["--log", log2, "verify"]), 1)




class TestBadInput(Base):
    def test_a_line_that_is_not_an_object_is_reported(self):
        core.add_evidence(self.log, self.f, "A", "r")
        with open(self.log, "a", encoding="utf-8") as fh:
            fh.write("[]\n")
        with self.assertRaises(core.CustodyError) as ctx:
            core.read_log(self.log)
        self.assertIn("not a JSON object", str(ctx.exception))

    def test_verify_on_such_a_log_exits_two(self):
        core.add_evidence(self.log, self.f, "A", "r")
        with open(self.log, "a", encoding="utf-8") as fh:
            fh.write("[]\n")
        self.assertEqual(main(["--log", self.log, "verify"]), 2)

    def test_report_for_a_case_with_no_entries_is_an_error(self):
        core.add_evidence(self.log, self.f, "A", "r", case_id="CR-1")
        self.assertEqual(main(["--log", self.log, "report", "--case", "NOPE"]), 2)

    def test_report_for_a_case_with_entries_still_works(self):
        core.add_evidence(self.log, self.f, "A", "r", case_id="CR-1")
        self.assertEqual(main(["--log", self.log, "report", "--case", "CR-1"]), 0)




class TestCheckFilesOutput(Base):
    def test_missing_files_are_named(self):
        import contextlib
        import io
        core.add_evidence(self.log, self.f, "A", "r", evidence_id="EV-001")
        os.remove(self.f)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--log", self.log, "verify", "--check-files", self.d])
        text = out.getvalue()
        self.assertIn("not found in folder: 1 (EV-001)", text)

    def test_no_missing_files_prints_no_list(self):
        import contextlib
        import io
        core.add_evidence(self.log, self.f, "A", "r")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--log", self.log, "verify", "--check-files", self.d])
        self.assertIn("not found in folder: 0\n", out.getvalue())
if __name__ == "__main__":
    unittest.main()
