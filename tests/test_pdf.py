import json
import os
import tempfile
import unittest

from custody_log import core, profile as profiles
from custody_log.cli import main
from custody_log.pdf import build_pdf


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cwd = os.getcwd()
        os.chdir(self.d)
        os.mkdir("profiles")
        with open(os.path.join("profiles", "lab.json"), "w", encoding="utf-8") as fh:
            json.dump({"name": "Example Lab",
                       "fields": [{"key": "case_number", "label": "Case number", "required_on": ["add"]}],
                       "columns": ["index", "timestamp", "action", "from", "to", "case_number", "reason"]}, fh)
        self.log = os.path.join(self.d, "log.jsonl")
        self.f = os.path.join(self.d, "disk.img")
        with open(self.f, "wb") as fh:
            fh.write(b"evidence bytes")
        core.init_log(self.log)

    def tearDown(self):
        os.chdir(self.cwd)

    def one_item(self):
        core.add_evidence(self.log, self.f, "Akshay", "seized at scene",
                          timestamp="2026-12-10T00:00:00Z")
        return core.read_log(self.log)

    def raw(self, data):
        return data.decode("latin-1")

    def text(self, data):
        """Decoded stream with PDF string escapes removed."""
        return (data.decode("latin-1").replace("\\(", "(").replace("\\)", ")")
                .replace("\\\\", "\\"))


class TestStructure(Base):
    def test_is_a_pdf(self):
        data = build_pdf(self.one_item())
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))

    def test_xref_offsets_point_at_objects(self):
        data = build_pdf(self.one_item())
        text = self.raw(data)
        start = text.rindex("startxref")
        offset = int(text[start:].split()[1])
        self.assertEqual(text[offset:offset + 4], "xref")
        lines = text[offset:].splitlines()
        count = int(lines[1].split()[1])
        for i in range(1, count):
            off = int(lines[2 + i].split()[0])
            self.assertTrue(text[off:].startswith("%d 0 obj" % i), "object %d offset is wrong" % i)

    def test_page_count_and_footers(self):
        self.one_item()
        data = build_pdf(core.read_log(self.log))
        self.assertEqual(self.raw(data).count("/Type /Page "), 1)
        self.assertIn("Page 1 of 1", self.raw(data))

    def test_long_log_paginates(self):
        for i in range(25):
            core.add_evidence(self.log, self.f, "Akshay", "exhibit %d" % i)
        data = build_pdf(core.read_log(self.log))
        text = self.raw(data)
        self.assertGreater(text.count("/Type /Page "), 1)
        self.assertIn("Page 2 of", text)

    def test_parentheses_and_backslashes_are_escaped(self):
        core.add_evidence(self.log, self.f, "A", "seized (bag 3) \\ tag")
        text = self.raw(build_pdf(core.read_log(self.log)))
        self.assertIn("seized \\(bag 3\\) \\\\ tag", text)


class TestContent(Base):
    def test_content_is_present(self):
        entries = self.one_item()
        text = self.text(build_pdf(entries))
        self.assertIn("Log integrity: INTACT (1 entries)", text)
        self.assertIn("EV-001: disk.img", text)
        self.assertIn(entries[0]["sha256"], text)
        self.assertIn("Current holder: Akshay", text)
        self.assertIn("does not prove who the people named are", text)

    def test_broken_chain_is_reported(self):
        entries = self.one_item()
        entries[0]["actor"] = "Someone else"
        text = self.raw(build_pdf(entries))
        self.assertIn("Log integrity: BROKEN", text)
        self.assertIn("Problems found:", text)
        self.assertIn("edited?", text)

    def test_profile_columns_are_used(self):
        main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", "r",
              "--profile", "lab", "--field", "case_number=CR-1"])
        prof = profiles.load_profile("lab")
        text = self.text(build_pdf(core.read_log(self.log), None, prof))
        self.assertIn("Case", text)
        self.assertIn("CR-1", text)
        self.assertIn("Format: Example Lab", text)
        self.assertIn(prof.sha256, text)

    def test_long_reason_wraps_into_words(self):
        core.add_evidence(self.log, self.f, "A", "collected from the scene and sealed in bag 12")
        text = self.raw(build_pdf(core.read_log(self.log)))
        self.assertIn("collected", text)
        self.assertIn("bag 12", text)

    def test_characters_outside_latin1_become_question_marks(self):
        core.add_evidence(self.log, self.f, "A", "seized near \u0915\u093f\u0932\u093e")
        data = build_pdf(core.read_log(self.log))
        self.assertIn("seized near ?", self.raw(data))


class TestCli(Base):
    def test_pdf_flag_writes_a_file(self):
        core.add_evidence(self.log, self.f, "A", "r")
        out = os.path.join(self.d, "r.pdf")
        code = main(["--log", self.log, "report", "--pdf", out])
        self.assertEqual(code, 0)
        with open(out, "rb") as fh:
            self.assertTrue(fh.read().startswith(b"%PDF-1.4"))

    def test_markdown_output_is_unchanged_when_pdf_is_also_written(self):
        core.add_evidence(self.log, self.f, "A", "r")
        md = os.path.join(self.d, "r.md")
        code = main(["--log", self.log, "report", "--out", md, "--pdf", os.path.join(self.d, "r.pdf")])
        self.assertEqual(code, 0)
        with open(md) as fh:
            text = fh.read()
        self.assertIn("| # | Time (UTC) | Action | From | To | Reason |", text)
        self.assertNotIn("Format:", text)


if __name__ == "__main__":
    unittest.main()
