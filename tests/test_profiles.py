import json
import os
import tempfile
import unittest

from custody_log import core, profile as profiles
from custody_log.cli import main
from custody_log.report import build_report


LAB = {
    "name": "Example Lab",
    "title": "Chain of custody report - Example Lab format",
    "fields": [
        {"key": "case_number", "label": "Case number", "required_on": ["add"]},
        {"key": "exhibit_number", "label": "Exhibit number", "required_on": ["add"]},
        {"key": "seal_number", "label": "Seal number", "required_on": ["handover"]},
    ],
    "columns": ["index", "timestamp", "action", "from", "to",
                "case_number", "exhibit_number", "seal_number", "reason"],
}


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cwd = os.getcwd()
        os.chdir(self.d)
        os.mkdir("profiles")
        self.log = os.path.join(self.d, "log.jsonl")
        self.f = os.path.join(self.d, "disk.img")
        with open(self.f, "wb") as fh:
            fh.write(b"evidence bytes")
        core.init_log(self.log)
        self.profile_path = os.path.join(self.d, "profiles", "lab.json")
        with open(self.profile_path, "w", encoding="utf-8") as fh:
            json.dump(LAB, fh)

    def tearDown(self):
        os.chdir(self.cwd)

    def write_profile(self, data, name="lab.json"):
        path = os.path.join(self.d, "profiles", name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        return path

    def entries(self):
        return core.read_log(self.log)


class TestLoading(Base):
    def test_loads_by_path(self):
        p = profiles.load_profile(self.profile_path)
        self.assertEqual(p.name, "Example Lab")
        self.assertEqual(p.field_keys(), ["case_number", "exhibit_number", "seal_number"])
        self.assertEqual(p.required_for("add")[0]["key"], "case_number")

    def test_loads_by_name_from_profiles_dir(self):
        p = profiles.load_profile("lab")
        # realpath both sides: macOS temp dirs come back as /private/var/...
        self.assertEqual(os.path.realpath(p.path), os.path.realpath(self.profile_path))
        self.assertEqual(len(p.sha256), 64)

    def test_missing_profile_says_where_it_looked(self):
        with self.assertRaises(core.CustodyError) as ctx:
            profiles.load_profile("nope")
        self.assertIn("profile not found", str(ctx.exception))
        self.assertIn("nope.json", str(ctx.exception))

    def test_invalid_json_is_reported(self):
        with open(os.path.join(self.d, "profiles", "bad.json"), "w") as fh:
            fh.write("{not json")
        with self.assertRaises(core.CustodyError) as ctx:
            profiles.load_profile("bad")
        self.assertIn("not valid JSON", str(ctx.exception))

    def test_field_key_cannot_shadow_a_log_key(self):
        self.write_profile({"name": "X", "fields": [{"key": "sha256"}]})
        with self.assertRaises(core.CustodyError) as ctx:
            profiles.load_profile("lab")
        self.assertIn("already a log field", str(ctx.exception))

    def test_bad_field_key_is_rejected(self):
        self.write_profile({"name": "X", "fields": [{"key": "Case Number"}]})
        with self.assertRaises(core.CustodyError):
            profiles.load_profile("lab")

    def test_unknown_report_column_is_rejected(self):
        self.write_profile({"name": "X", "columns": ["index", "made_up"]})
        with self.assertRaises(core.CustodyError) as ctx:
            profiles.load_profile("lab")
        self.assertIn("not a log field", str(ctx.exception))

    def test_bad_required_on_is_rejected(self):
        self.write_profile({"name": "X", "fields": [{"key": "a", "required_on": ["report"]}]})
        with self.assertRaises(core.CustodyError):
            profiles.load_profile("lab")


class TestRequiredFields(Base):
    def test_add_without_required_field_fails_and_writes_nothing(self):
        code = main(["--log", self.log, "add", self.f, "--actor", "Akshay", "--reason", "seized",
                     "--profile", "lab"])
        self.assertEqual(code, 2)
        self.assertEqual(self.entries(), [])

    def test_add_with_required_fields_succeeds(self):
        code = main(["--log", self.log, "add", self.f, "--actor", "Akshay", "--reason", "seized",
                     "--profile", "lab", "--field", "case_number=CR-7/2026",
                     "--field", "exhibit_number=P-1"])
        self.assertEqual(code, 0)
        e = self.entries()[0]
        self.assertEqual(e["fields"], {"case_number": "CR-7/2026", "exhibit_number": "P-1"})

    def test_seal_number_only_required_on_handover(self):
        main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", "seized",
              "--profile", "lab", "--field", "case_number=C1", "--field", "exhibit_number=E1"])
        code = main(["--log", self.log, "handover", "EV-001", "--from", "A", "--to", "B",
                     "--reason", "analysis", "--profile", "lab"])
        self.assertEqual(code, 2)
        code = main(["--log", self.log, "handover", "EV-001", "--from", "A", "--to", "B",
                     "--reason", "analysis", "--profile", "lab", "--field", "seal_number=S-9"])
        self.assertEqual(code, 0)
        self.assertEqual(self.entries()[-1]["fields"], {"seal_number": "S-9"})

    def test_unknown_field_is_rejected(self):
        code = main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", "r",
                     "--profile", "lab", "--field", "case_nubmer=C1",
                     "--field", "exhibit_number=E1"])
        self.assertEqual(code, 2)
        self.assertEqual(self.entries(), [])

    def test_field_needs_a_value(self):
        code = main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", "r",
                     "--profile", "lab", "--field", "case_number="])
        self.assertEqual(code, 2)

    def test_same_field_twice_is_rejected(self):
        code = main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", "r",
                     "--profile", "lab", "--field", "case_number=C1",
                     "--field", "case_number=C2"])
        self.assertEqual(code, 2)


class TestHashingUnchanged(Base):
    def test_no_profile_means_no_fields_key_and_same_hash(self):
        e = core.add_evidence(self.log, self.f, "Akshay", "seized", timestamp="2026-12-10T00:00:00Z")
        self.assertNotIn("fields", e)
        expected = {
            "index": 1,
            "timestamp": "2026-12-10T00:00:00Z",
            "action": "add",
            "evidence_id": "EV-001",
            "filename": "disk.img",
            "sha256": core.sha256_file(self.f),
            "size_bytes": 14,
            "actor": "Akshay",
            "from": "",
            "to": "Akshay",
            "reason": "seized",
            "prev_hash": core.GENESIS,
        }
        self.assertEqual(e["entry_hash"], core.compute_entry_hash(expected))

    def test_extra_fields_are_covered_by_the_hash(self):
        e = core.add_evidence(self.log, self.f, "A", "r", extra_fields={"case_number": "C1"})
        self.assertEqual(core.verify_chain(self.entries()), [])
        raw = self.entries()
        raw[0]["fields"]["case_number"] = "C2"
        problems = core.verify_chain(raw)
        self.assertTrue(any("edited" in p for p in problems))

    def test_profile_log_verifies_without_the_profile(self):
        main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", "r",
              "--profile", "lab", "--field", "case_number=C1", "--field", "exhibit_number=E1"])
        os.remove(self.profile_path)
        code = main(["--log", self.log, "verify"])
        self.assertEqual(code, 0)

    def test_chain_links_across_profile_and_plain_entries(self):
        main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", "r",
              "--profile", "lab", "--field", "case_number=C1", "--field", "exhibit_number=E1"])
        core.handover(self.log, "EV-001", "A", "B", "plain entry, no profile")
        self.assertEqual(core.verify_chain(self.entries()), [])


class TestReport(Base):
    def test_report_uses_profile_columns_and_labels(self):
        main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", "seized",
              "--profile", "lab", "--field", "case_number=C1", "--field", "exhibit_number=E1"])
        main(["--log", self.log, "handover", "EV-001", "--from", "A", "--to", "B",
              "--reason", "analysis", "--profile", "lab", "--field", "seal_number=S-9"])
        p = profiles.load_profile("lab")
        text = build_report(self.entries(), None, p)
        header = [ln for ln in text.splitlines() if ln.startswith("| ") and "Case number" in ln][0]
        self.assertEqual(header,
                         "| # | Time (UTC) | Action | From | To | Case number | Exhibit number | Seal number | Reason |")
        self.assertIn("| 1 |", text)
        self.assertIn("C1", text)
        self.assertIn("S-9", text)
        self.assertIn("# Chain of custody report - Example Lab format", text)

    def test_report_names_the_format_and_profile_hash(self):
        p = profiles.load_profile("lab")
        core.add_evidence(self.log, self.f, "A", "r")
        text = build_report(self.entries(), None, p)
        self.assertIn("Format: Example Lab (profile sha256 `%s`)" % p.sha256, text)

    def test_report_still_shows_fields_the_profile_does_not_list(self):
        core.add_evidence(self.log, self.f, "A", "r", extra_fields={"seal_number": "S-1"})
        self.write_profile({"name": "Min", "fields": [{"key": "case_number"}],
                            "columns": ["index", "action", "to"]}, "min.json")
        p = profiles.load_profile("min")
        text = build_report(self.entries(), None, p)
        self.assertIn("Seal number", text)
        self.assertIn("S-1", text)

    def test_default_report_has_no_format_line(self):
        core.add_evidence(self.log, self.f, "A", "r")
        text = build_report(self.entries())
        self.assertNotIn("Format:", text)
        self.assertIn("| # | Time (UTC) | Action | From | To | Reason |", text)


class TestProfileCommand(Base):
    def test_show_details(self):
        code = main(["profile", "lab"])
        self.assertEqual(code, 0)

    def test_unknown_profile_returns_2(self):
        self.assertEqual(main(["profile", "missing"]), 2)


if __name__ == "__main__":
    unittest.main()
