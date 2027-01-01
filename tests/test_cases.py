import json
import os
import tempfile
import unittest

from custody_log import core
from custody_log.cli import main
from custody_log.pdf import build_pdf
from custody_log.report import build_report


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cwd = os.getcwd()
        os.chdir(self.d)
        self.log = os.path.join(self.d, "log.jsonl")
        self.f = os.path.join(self.d, "disk.img")
        with open(self.f, "wb") as fh:
            fh.write(b"evidence bytes")
        core.init_log(self.log)

    def tearDown(self):
        os.chdir(self.cwd)

    def entries(self):
        return core.read_log(self.log)

    def case_log(self):
        core.add_evidence(self.log, self.f, "Akshay", "seized", evidence_id="EV-001", case_id="CR-12/2026")
        core.add_evidence(self.log, self.f, "Akshay", "seized", evidence_id="EV-002", case_id="CR-12/2026")
        core.handover(self.log, "EV-001", "Akshay", "Lab", "analysis")


class TestCaseStamping(Base):
    def test_add_records_the_case_and_starts_the_exhibit_chain(self):
        e = core.add_evidence(self.log, self.f, "A", "r", case_id="CR-1")
        self.assertEqual(e["case_id"], "CR-1")
        self.assertEqual(e["prev_exhibit_hash"], core.GENESIS)

    def test_each_exhibit_has_its_own_chain(self):
        core.add_evidence(self.log, self.f, "A", "r", evidence_id="EV-001", case_id="CR-1")
        second = core.add_evidence(self.log, self.f, "A", "r", evidence_id="EV-002", case_id="CR-1")
        self.assertEqual(second["prev_exhibit_hash"], core.GENESIS)
        link = core.handover(self.log, "EV-001", "A", "B", "r")
        self.assertEqual(link["prev_exhibit_hash"], self.entries()[0]["entry_hash"])

    def test_handover_inherits_the_case(self):
        self.case_log()
        self.assertEqual(self.entries()[2]["case_id"], "CR-12/2026")

    def test_handover_can_name_a_different_case(self):
        self.case_log()
        e = core.handover(self.log, "EV-002", "Akshay", "Lab", "moved", case_id="CR-99/2026")
        self.assertEqual(e["case_id"], "CR-99/2026")

    def test_no_case_keeps_the_old_entry_shape(self):
        e = core.add_evidence(self.log, self.f, "A", "r")
        self.assertNotIn("case_id", e)
        self.assertNotIn("prev_exhibit_hash", e)

    def test_a_log_can_mix_cases_and_plain_entries(self):
        self.case_log()
        core.add_evidence(self.log, self.f, "A", "no case here", evidence_id="EV-003")
        self.assertEqual(core.verify_chain(self.entries()), [])


class TestCaseVerification(Base):
    def test_chain_intact_with_cases(self):
        self.case_log()
        self.assertEqual(core.verify_chain(self.entries()), [])

    def test_broken_exhibit_link_is_reported(self):
        self.case_log()
        rows = self.entries()
        rows[2]["prev_exhibit_hash"] = core.GENESIS
        problems = core.verify_chain(rows)
        self.assertTrue(any("prev_exhibit_hash" in p for p in problems))

    def test_verify_one_exhibit_on_its_own(self):
        self.case_log()
        self.assertEqual(core.verify_exhibit(self.entries(), "EV-001"), [])
        rows = self.entries()
        rows[2]["reason"] = "changed"
        self.assertTrue(core.verify_exhibit(rows, "EV-001"))

    def test_unknown_exhibit_is_reported(self):
        self.case_log()
        self.assertTrue(core.verify_exhibit(self.entries(), "EV-404"))

    def test_old_logs_without_cases_still_verify(self):
        core.add_evidence(self.log, self.f, "A", "r")
        core.handover(self.log, "EV-001", "A", "B", "r")
        self.assertEqual(core.verify_chain(self.entries()), [])
        self.assertEqual(main(["--log", self.log, "verify"]), 0)


class TestCaseCli(Base):
    def test_verify_exhibit_flag(self):
        self.case_log()
        self.assertEqual(main(["--log", self.log, "verify", "--exhibit", "EV-001"]), 0)

    def test_cases_command_lists_exhibits(self):
        self.case_log()
        core.add_evidence(self.log, self.f, "A", "r", evidence_id="EV-003", case_id="CR-13/2026")
        self.assertEqual(main(["--log", self.log, "cases"]), 0)

    def test_report_filters_to_one_case(self):
        self.case_log()
        core.add_evidence(self.log, self.f, "A", "r", evidence_id="EV-003", case_id="CR-13/2026")
        text = build_report([e for e in self.entries() if e.get("case_id") == "CR-12/2026"])
        self.assertIn("Case: **CR-12/2026**", text)
        self.assertIn("EV-001", text)
        self.assertIn("EV-002", text)
        self.assertNotIn("EV-003", text)

    def test_report_shows_each_exhibit_head(self):
        self.case_log()
        rows = self.entries()
        text = build_report(rows)
        self.assertIn("- Exhibit head hash: `%s`" % rows[2]["entry_hash"], text)
        self.assertIn("- Exhibit head hash: `%s`" % rows[1]["entry_hash"], text)

    def test_pdf_carries_the_exhibit_head(self):
        self.case_log()
        rows = self.entries()
        data = build_pdf(rows)
        self.assertIn(rows[2]["entry_hash"].encode(), data)

    def test_report_shows_the_case_column(self):
        self.case_log()
        text = build_report(self.entries())
        self.assertIn("| # | Case | Time (UTC) | Action | From | To | Reason |", text)
        self.assertIn("CR-12/2026", text)

    def test_report_without_cases_has_no_case_column(self):
        core.add_evidence(self.log, self.f, "A", "r")
        text = build_report(self.entries())
        self.assertIn("| # | Time (UTC) | Action | From | To | Reason |", text)

    def test_pdf_names_the_case(self):
        self.case_log()
        data = build_pdf(self.entries())
        self.assertIn(b"Case: CR-12/2026", data)

    def test_pdf_of_a_filtered_case_names_it(self):
        self.case_log()
        rows = [e for e in self.entries() if e.get("case_id") == "CR-12/2026"]
        self.assertIn(b"Case: CR-12/2026", build_pdf(rows))

    def test_pdf_without_cases_has_no_case_line(self):
        core.add_evidence(self.log, self.f, "A", "r")
        self.assertNotIn(b"Case:", build_pdf(self.entries()))

    def test_pdf_carries_the_case_column(self):
        self.case_log()
        data = build_pdf(self.entries())
        text = data.decode("latin-1")
        self.assertIn("Case", text)
        self.assertIn("CR-12/2026", text)

    def test_head_per_exhibit(self):
        self.case_log()
        rows = self.entries()
        self.assertEqual(core.exhibit_head(rows, "EV-001"), rows[2]["entry_hash"])
        self.assertEqual(core.exhibit_head(rows, "EV-002"), rows[1]["entry_hash"])

    def test_head_per_exhibit_unknown_id(self):
        self.case_log()
        with self.assertRaises(core.CustodyError):
            core.exhibit_head(self.entries(), "EV-404")

    def test_verify_exhibit_against_a_saved_head(self):
        self.case_log()
        saved = core.exhibit_head(self.entries(), "EV-001")
        self.assertEqual(main(["--log", self.log, "verify", "--exhibit", "EV-001", "--head", saved]), 0)

    def test_a_removed_last_entry_fails_against_the_saved_head(self):
        self.case_log()
        saved = core.exhibit_head(self.entries(), "EV-001")
        rows = self.entries()
        with open(self.log, "w", encoding="utf-8") as fh:
            for r in rows[:-1]:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
        self.assertEqual(main(["--log", self.log, "verify", "--exhibit", "EV-001", "--head", saved]), 1)

    def test_a_wrong_head_fails(self):
        self.case_log()
        self.assertEqual(main(["--log", self.log, "verify", "--exhibit", "EV-001",
                               "--head", "0" * 64]), 1)

    def test_head_exhibit_flag(self):
        self.case_log()
        self.assertEqual(main(["--log", self.log, "head", "--exhibit", "EV-001"]), 0)
        self.assertEqual(main(["--log", self.log, "head", "--exhibit", "EV-404"]), 2)

    def test_verify_exhibit_works_on_a_log_with_no_cases(self):
        core.add_evidence(self.log, self.f, "A", "r")
        core.handover(self.log, "EV-001", "A", "B", "r")
        entries = core.read_log(self.log)
        self.assertEqual(core.verify_exhibit(entries, "EV-001"), [])
        self.assertEqual(main(["--log", self.log, "verify", "--exhibit", "EV-001"]), 0)

    def test_verify_exhibit_still_catches_a_broken_link_in_a_case_log(self):
        self.case_log()
        core.handover(self.log, "EV-002", "Akshay", "Lab", "analysis")
        entries = core.read_log(self.log)
        self.assertEqual(core.verify_exhibit(entries, "EV-002"), [])
        rows = [e for e in entries if e["evidence_id"] == "EV-002"]
        rows[-1]["prev_exhibit_hash"] = core.GENESIS
        self.assertTrue(any("prev_exhibit_hash" in p for p in core.verify_exhibit(entries, "EV-002")))

    def test_a_deleted_exhibit_link_is_caught_as_a_changed_entry(self):
        self.case_log()
        entries = core.read_log(self.log)
        rows = [e for e in entries if e["evidence_id"] == "EV-001"]
        rows[-1].pop("prev_exhibit_hash", None)
        problems = core.verify_exhibit(entries, "EV-001")
        self.assertTrue(any("contents do not match entry_hash" in p for p in problems))

    def test_list_shows_the_case(self):
        import contextlib
        import io
        self.case_log()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--log", self.log, "list"])
        self.assertIn("EV-001 [CR-12/2026]", out.getvalue())

    def test_list_without_cases_has_no_brackets(self):
        import contextlib
        import io
        core.add_evidence(self.log, self.f, "A", "r")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--log", self.log, "list"])
        self.assertNotIn("[", out.getvalue())

    def test_list_filters_by_case(self):
        self.case_log()
        core.add_evidence(self.log, self.f, "A", "r", evidence_id="EV-003", case_id="CR-13/2026")
        self.assertEqual(main(["--log", self.log, "list", "--case", "CR-12/2026"]), 0)

    def test_list_with_no_entries_for_a_case_says_so(self):
        import contextlib
        import io
        self.case_log()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--log", self.log, "list", "--case", "CR-99/2026"])
        self.assertEqual(code, 2)
        self.assertIn("no entries for case CR-99/2026", err.getvalue())

    def test_list_still_prints_the_entries_of_a_case(self):
        import contextlib
        import io
        self.case_log()
        core.add_evidence(self.log, self.f, "A", "r", evidence_id="EV-003", case_id="CR-13/2026")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["--log", self.log, "list", "--case", "CR-12/2026"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("EV-001", text)
        self.assertNotIn("EV-003", text)


if __name__ == "__main__":
    unittest.main()
