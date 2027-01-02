import os
import tempfile
import unittest

from custody_log import core, importers, signing
from custody_log.cli import main


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cwd = os.getcwd()
        os.chdir(self.d)
        self.log = os.path.join(self.d, "log.jsonl")
        core.init_log(self.log)
        os.mkdir("evidence")
        with open(os.path.join("evidence", "EV-001"), "wb") as fh:
            fh.write(b"laptop bytes")
        with open(os.path.join("evidence", "EV-002"), "wb") as fh:
            fh.write(b"phone bytes")
        self.csv = os.path.join(self.d, "reg.csv")
        with open(self.csv, "w", encoding="utf-8") as fh:
            fh.write("Case No,Exhibit No,Description,Collected by\n")
            fh.write("CR-12/2026,EV-001,Seized laptop,Akshay\n")
            fh.write("CR-12/2026,EV-002,Phone from drawer,Akshay\n")
            fh.write("CR-12/2026,EV-003,USB stick not in folder,Akshay\n")

    def tearDown(self):
        os.chdir(self.cwd)

    def entries(self):
        return core.read_log(self.log)


class TestReading(Base):
    def test_reads_csv_and_guesses_columns(self):
        headers, rows = importers.read_register(self.csv)
        self.assertEqual(headers, ["Case No", "Exhibit No", "Description", "Collected by"])
        self.assertEqual(len(rows), 3)
        mapping = importers.guess_mapping(headers)
        self.assertEqual(mapping["evidence_id"], "Exhibit No")
        self.assertEqual(mapping["case_id"], "Case No")
        self.assertEqual(mapping["reason"], "Description")
        self.assertEqual(mapping["actor"], "Collected by")

    def test_reads_xlsx(self):
        path = os.path.join(self.d, "reg.xlsx")
        with open(path, "wb") as fh:
            fh.write(importers.xlsx_bytes([["Case No", "Exhibit No", "Description"],
                                           ["CR-1/2026", "EV-010", "Router"]]))
        headers, rows = importers.read_register(path)
        self.assertEqual(headers, ["Case No", "Exhibit No", "Description"])
        self.assertEqual(rows, [["CR-1/2026", "EV-010", "Router"]])

    def test_unknown_file_type_is_refused(self):
        path = os.path.join(self.d, "reg.txt")
        open(path, "w").close()
        with self.assertRaises(core.CustodyError):
            importers.read_register(path)

    def test_a_file_that_is_not_a_zip_is_refused(self):
        path = os.path.join(self.d, "fake.xlsx")
        with open(path, "w") as fh:
            fh.write("not a zip")
        with self.assertRaises(core.CustodyError):
            importers.read_register(path)


class TestImport(Base):
    def test_imports_rows_with_files(self):
        code = main(["--log", self.log, "import", self.csv, "--dir", "evidence"])
        self.assertEqual(code, 0)
        rows = self.entries()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["evidence_id"], "EV-001")
        self.assertEqual(rows[0]["case_id"], "CR-12/2026")
        self.assertEqual(rows[0]["actor"], "Akshay")
        self.assertEqual(rows[0]["reason"], "Seized laptop")
        self.assertEqual(core.verify_chain(rows), [])

    def test_dry_run_writes_nothing(self):
        code = main(["--log", self.log, "import", self.csv, "--dir", "evidence", "--dry-run"])
        self.assertEqual(code, 0)
        self.assertEqual(self.entries(), [])

    def test_missing_files_are_skipped_by_default(self):
        main(["--log", self.log, "import", self.csv, "--dir", "evidence"])
        ids = [e["evidence_id"] for e in self.entries()]
        self.assertNotIn("EV-003", ids)

    def test_allow_missing_files_records_them_without_a_hash(self):
        main(["--log", self.log, "import", self.csv, "--dir", "evidence", "--allow-missing-files"])
        rows = self.entries()
        self.assertEqual(len(rows), 3)
        last = rows[-1]
        self.assertEqual(last["evidence_id"], "EV-003")
        self.assertEqual(last["sha256"], "")
        self.assertEqual(last["size_bytes"], 0)
        self.assertEqual(last["fields"]["no_file"], "true")
        self.assertEqual(core.verify_chain(rows), [])

    def test_report_says_when_an_entry_has_no_hash(self):
        from custody_log.report import build_report
        main(["--log", self.log, "import", self.csv, "--dir", "evidence", "--allow-missing-files"])
        text = build_report(self.entries())
        self.assertIn("not hashed (recorded from a register, no file)", text)

    def test_check_files_skips_entries_with_no_hash(self):
        main(["--log", self.log, "import", self.csv, "--dir", "evidence", "--allow-missing-files"])
        problems, checked, missing = core.check_files(self.entries(), "evidence")
        self.assertEqual(problems, [])
        self.assertNotIn("EV-003", missing)

    def test_map_overrides_guessed_columns(self):
        path = os.path.join(self.d, "odd.csv")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("Item Ref,Notes,Who\n")
            fh.write("EV-001,Seized laptop,Akshay\n")
        code = main(["--log", self.log, "import", path, "--dir", "evidence",
                     "--map", "evidence_id=Item Ref", "--map", "reason=Notes", "--map", "actor=Who"])
        self.assertEqual(code, 0)
        self.assertEqual(self.entries()[0]["reason"], "Seized laptop")

    def test_unknown_map_field_is_an_error(self):
        code = main(["--log", self.log, "import", self.csv, "--map", "colour=Notes"])
        self.assertEqual(code, 2)
        self.assertEqual(self.entries(), [])

    def test_a_column_that_is_not_there_is_an_error(self):
        code = main(["--log", self.log, "import", self.csv, "--map", "reason=Nowhere"])
        self.assertEqual(code, 2)

    def test_register_without_an_exhibit_column_is_an_error(self):
        path = os.path.join(self.d, "noex.csv")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("Notes,Who\nSeized laptop,Akshay\n")
        code = main(["--log", self.log, "import", path, "--dir", "evidence"])
        self.assertEqual(code, 2)

    def test_duplicate_ids_inside_the_register_are_skipped(self):
        path = os.path.join(self.d, "dup.csv")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("Exhibit No,Description\n")
            fh.write("EV-001,first\n")
            fh.write("EV-001,second\n")
        main(["--log", self.log, "import", path, "--dir", "evidence"])
        self.assertEqual(len(self.entries()), 1)

    def test_ids_already_in_the_log_stop_the_import(self):
        core.add_evidence(self.log, os.path.join("evidence", "EV-001"), "Akshay", "seized",
                          evidence_id="EV-001")
        before = len(self.entries())
        code = main(["--log", self.log, "import", self.csv, "--dir", "evidence"])
        self.assertEqual(code, 2)
        self.assertEqual(len(self.entries()), before)

    def test_imported_entries_can_be_signed(self):
        keyfile = os.path.join(self.d, "akshay.key")
        keys = os.path.join(self.d, "custody-keys.json")
        signing.new_key("Akshay", keyfile, keys)
        code = main(["--log", self.log, "import", self.csv, "--dir", "evidence", "--sign", keyfile])
        self.assertEqual(code, 0)
        rows = self.entries()
        self.assertEqual(rows[0]["signed_by"], "Akshay")
        self.assertEqual(core.verify_chain(rows, keys=signing.load_keys(keys)), [])

    def test_skip_rows_ignores_a_title_row(self):
        path = os.path.join(self.d, "titled.csv")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("Evidence register - Case CR-1/2026\n")
            fh.write("Printed 2026-12-22\n")
            fh.write("Exhibit No,Description,Collected by\n")
            fh.write("EV-001,Laptop,Akshay\n")
        headers, rows = importers.read_register(path, 0, 2)
        self.assertEqual(headers, ["Exhibit No", "Description", "Collected by"])
        self.assertEqual(rows, [["EV-001", "Laptop", "Akshay"]])

    def test_skip_rows_end_to_end(self):
        path = os.path.join(self.d, "titled.csv")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("Register for CR-1/2026\n")
            fh.write("Exhibit No,Description,Collected by\n")
            fh.write("EV-001,Laptop,Akshay\n")
        self.assertEqual(main(["--log", self.log, "import", path, "--dir", "evidence",
                               "--skip-rows", "1"]), 0)
        self.assertEqual(self.entries()[0]["evidence_id"], "EV-001")

    def test_negative_skip_rows_is_an_error(self):
        self.assertEqual(main(["--log", self.log, "import", self.csv, "--skip-rows", "-1"]), 2)

    def test_reads_a_tab_separated_register(self):
        path = os.path.join(self.d, "reg.tsv")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("Case No\tExhibit No\tDescription\tCollected by\n")
            fh.write("CR-1/2026\tEV-001\tLaptop\tAkshay\n")
        headers, rows = importers.read_register(path)
        self.assertEqual(headers, ["Case No", "Exhibit No", "Description", "Collected by"])
        self.assertEqual(rows, [["CR-1/2026", "EV-001", "Laptop", "Akshay"]])

    def test_import_from_tsv_end_to_end(self):
        path = os.path.join(self.d, "reg.tsv")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("Exhibit No\tDescription\tCollected by\n")
            fh.write("EV-001\tLaptop\tAkshay\n")
        self.assertEqual(main(["--log", self.log, "import", path, "--dir", "evidence"]), 0)
        self.assertEqual(self.entries()[0]["evidence_id"], "EV-001")
        self.assertEqual(core.verify_chain(self.entries()), [])

    def test_import_from_xlsx_end_to_end(self):
        path = os.path.join(self.d, "reg.xlsx")
        with open(path, "wb") as fh:
            fh.write(importers.xlsx_bytes([["Case No", "Exhibit No", "Description", "Collected by"],
                                           ["CR-9/2026", "EV-001", "Laptop", "Akshay"]]))
        code = main(["--log", self.log, "import", path, "--dir", "evidence"])
        self.assertEqual(code, 0)
        rows = self.entries()
        self.assertEqual(rows[0]["case_id"], "CR-9/2026")
        self.assertEqual(core.verify_chain(rows), [])


class TestFilesNamedAfterTheExhibit(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.ev = os.path.join(self.d, "evidence")
        os.makedirs(self.ev)
        self.log = os.path.join(self.d, "log.jsonl")
        core.init_log(self.log)
        self.register = os.path.join(self.d, "register.csv")
        with open(self.register, "w", encoding="utf-8") as f:
            f.write("Exhibit No,Description\nEV-001,Laptop\nEV-002,Phone\nEV-003,Missing\n")

    def test_a_file_named_with_an_extension_is_used(self):
        for name in ("EV-001.pdf", "EV-002.jpeg"):
            with open(os.path.join(self.ev, name), "wb") as f:
                f.write(b"bytes")
        self.assertEqual(main(["--log", self.log, "import", self.register, "--dir", self.ev]), 0)
        entries = core.read_log(self.log)
        self.assertEqual([e["filename"] for e in entries], ["EV-001.pdf", "EV-002.jpeg"])
        self.assertTrue(all(e["sha256"] for e in entries))

    def test_two_files_under_one_id_are_not_guessed_between(self):
        for name in ("EV-001.pdf", "EV-001.jpeg"):
            with open(os.path.join(self.ev, name), "wb") as f:
                f.write(b"bytes")
        plans, _skipped, _problems = importers.plan(
            ["Exhibit No", "Description"], [["EV-001", "Laptop"]],
            {"evidence_id": "Exhibit No", "reason": "Description"}, evidence_dir=self.ev)
        self.assertIsNone(plans[0]["path"])
        self.assertEqual(plans[0]["filename"], "EV-001")

    def test_an_exact_file_name_still_wins(self):
        with open(os.path.join(self.ev, "EV-001"), "wb") as f:
            f.write(b"exact")
        with open(os.path.join(self.ev, "EV-001.pdf"), "wb") as f:
            f.write(b"other")
        plans, _skipped, _problems = importers.plan(
            ["Exhibit No", "Description"], [["EV-001", "Laptop"]],
            {"evidence_id": "Exhibit No", "reason": "Description"}, evidence_dir=self.ev)
        self.assertEqual(os.path.basename(plans[0]["path"]), "EV-001")


if __name__ == "__main__":
    unittest.main()
