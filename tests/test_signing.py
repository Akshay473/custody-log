import json
import os
import stat
import tempfile
import unittest

from custody_log import core, ed25519, signing
from custody_log.cli import main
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
        self.keyfile = os.path.join(self.d, "akshay.key")
        self.keys = os.path.join(self.d, "custody-keys.json")
        signing.new_key("Akshay", self.keyfile, self.keys)

    def tearDown(self):
        os.chdir(self.cwd)

    def entries(self):
        return core.read_log(self.log)

    def add_signed(self):
        name, secret = signing.load_secret(self.keyfile)
        return core.add_evidence(self.log, self.f, "Akshay", "seized", sign_with=(name, secret))


class TestKeys(Base):
    def test_key_files_are_written(self):
        self.assertTrue(os.path.exists(self.keyfile))
        with open(self.keys) as fh:
            keys = json.load(fh)["keys"]
        self.assertIn("Akshay", keys)
        self.assertEqual(len(keys["Akshay"]), 64)

    def test_secret_key_is_private_on_posix(self):
        if os.name == "nt":
            self.skipTest("POSIX permissions only")
        mode = stat.S_IMODE(os.stat(self.keyfile).st_mode)
        self.assertEqual(mode, 0o600)

    def test_refuses_to_overwrite_a_key_file(self):
        with self.assertRaises(core.CustodyError):
            signing.new_key("Someone else", self.keyfile, self.keys)

    def test_key_list_cli(self):
        self.assertEqual(main(["key", "list", "--keys", self.keys]), 0)

    def test_secret_and_public_key_agree(self):
        name, secret = signing.load_secret(self.keyfile)
        self.assertEqual(name, "Akshay")
        self.assertEqual(ed25519.public_key(secret).hex(), signing.load_keys(self.keys)["Akshay"].hex())


class TestSignedEntries(Base):
    def test_signed_entry_records_who_and_the_signature(self):
        e = self.add_signed()
        self.assertEqual(e["signed_by"], "Akshay")
        self.assertEqual(len(e["signature"]), 128)

    def test_signing_does_not_change_the_entry_hash(self):
        e = self.add_signed()
        without = {k: v for k, v in e.items() if k != "signature"}
        self.assertEqual(core.compute_entry_hash(without), e["entry_hash"])

    def test_verify_with_keys_passes(self):
        self.add_signed()
        keys = signing.load_keys(self.keys)
        self.assertEqual(core.verify_chain(self.entries(), keys=keys), [])

    def test_verify_without_keys_does_not_check_signatures(self):
        self.add_signed()
        self.assertEqual(core.verify_chain(self.entries()), [])

    def test_require_signatures_fails_on_unsigned_entries(self):
        self.add_signed()
        core.add_evidence(self.log, self.f, "Someone", "unsigned")
        problems = core.verify_chain(self.entries(), keys=signing.load_keys(self.keys),
                                     require_signatures=True)
        self.assertTrue(any("not signed" in p for p in problems))

    def test_editing_a_signed_entry_is_caught_by_the_hash(self):
        self.add_signed()
        rows = self.entries()
        rows[0]["reason"] = "changed"
        problems = core.verify_chain(rows, keys=signing.load_keys(self.keys))
        self.assertTrue(any("edited?" in p for p in problems))

    def test_editing_and_recomputing_the_hash_is_caught_by_the_signature(self):
        # The interesting attack: change the entry and fix up entry_hash, which
        # needs no secret. The signature was made over the old hash.
        self.add_signed()
        rows = self.entries()
        rows[0]["reason"] = "changed"
        rows[0]["entry_hash"] = core.compute_entry_hash(rows[0])
        problems = core.verify_chain(rows, keys=signing.load_keys(self.keys))
        self.assertTrue(any("signature does not match" in p for p in problems))

    def test_swapping_the_name_breaks_the_signature(self):
        self.add_signed()
        rows = self.entries()
        rows[0]["signed_by"] = "Someone else"
        problems = core.verify_chain(rows, keys=signing.load_keys(self.keys))
        self.assertTrue(any("no public key" in p or "signature does not match" in p for p in problems))

    def test_a_signature_from_another_key_is_rejected(self):
        self.add_signed()
        other_key = os.path.join(self.d, "other.key")
        signing.new_key("Other", other_key, self.keys)
        _n, other_secret = signing.load_secret(other_key)
        rows = self.entries()
        rows[0]["signature"] = ed25519.sign(other_secret, bytes.fromhex(rows[0]["entry_hash"])).hex()
        problems = core.verify_chain(rows, keys=signing.load_keys(self.keys))
        self.assertTrue(any("signature does not match" in p for p in problems))

    def test_handover_can_be_signed(self):
        name, secret = signing.load_secret(self.keyfile)
        core.add_evidence(self.log, self.f, "Akshay", "seized")
        core.handover(self.log, "EV-001", "Akshay", "Lab", "analysis", sign_with=(name, secret))
        rows = self.entries()
        self.assertEqual(rows[1]["signed_by"], "Akshay")
        self.assertEqual(core.verify_chain(rows, keys=signing.load_keys(self.keys)), [])

    def test_unsigned_logs_are_unaffected(self):
        core.add_evidence(self.log, self.f, "A", "r")
        self.assertNotIn("signed_by", self.entries()[0])
        self.assertNotIn("signature", self.entries()[0])


class TestSigningCli(Base):
    def test_add_with_sign_flag(self):
        code = main(["--log", self.log, "add", self.f, "--actor", "Akshay", "--reason", "seized",
                     "--sign", self.keyfile])
        self.assertEqual(code, 0)
        self.assertIn("signature", self.entries()[0])

    def test_verify_cli_finds_the_keys_file(self):
        main(["--log", self.log, "add", self.f, "--actor", "Akshay", "--reason", "seized",
              "--sign", self.keyfile])
        self.assertEqual(main(["--log", self.log, "verify"]), 0)

    def test_verify_cli_fails_on_a_broken_signature(self):
        main(["--log", self.log, "add", self.f, "--actor", "Akshay", "--reason", "seized",
              "--sign", self.keyfile])
        rows = self.entries()
        rows[0]["reason"] = "changed"
        with open(self.log, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
        self.assertEqual(main(["--log", self.log, "verify"]), 1)

    def test_require_signatures_cli(self):
        main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", "r"])
        self.assertEqual(main(["--log", self.log, "verify", "--require-signatures"]), 1)

    def test_require_signatures_needs_a_keys_file(self):
        main(["--log", self.log, "add", self.f, "--actor", "Akshay", "--reason", "seized",
              "--sign", self.keyfile])
        os.remove(self.keys)
        code = main(["--log", self.log, "verify", "--require-signatures"])
        self.assertEqual(code, 2)

    def test_require_signatures_passes_with_the_keys_file(self):
        main(["--log", self.log, "add", self.f, "--actor", "Akshay", "--reason", "seized",
              "--sign", self.keyfile])
        self.assertEqual(main(["--log", self.log, "verify", "--require-signatures",
                               "--keys", self.keys]), 0)

    def test_plain_verify_does_not_need_a_keys_file(self):
        main(["--log", self.log, "add", self.f, "--actor", "Akshay", "--reason", "seized",
              "--sign", self.keyfile])
        os.remove(self.keys)
        self.assertEqual(main(["--log", self.log, "verify"]), 0)

    def test_missing_key_file_is_an_error(self):
        code = main(["--log", self.log, "add", self.f, "--actor", "A", "--reason", "r",
                     "--sign", os.path.join(self.d, "nope.key")])
        self.assertEqual(code, 2)


class TestExhibitVerification(Base):
    def rewrite(self, rows):
        rows[0]["reason"] = "changed"
        rows[0]["entry_hash"] = core.compute_entry_hash(rows[0])
        with open(self.log, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True) + "\n")

    def test_a_rewritten_exhibit_is_caught_with_keys(self):
        self.add_signed()
        rows = self.entries()
        self.rewrite(rows)
        problems = core.verify_exhibit(self.entries(), "EV-001", keys=signing.load_keys(self.keys))
        self.assertTrue(any("signature does not match" in p for p in problems))

    def test_without_keys_it_only_checks_the_chain(self):
        self.add_signed()
        rows = self.entries()
        self.rewrite(rows)
        self.assertEqual(core.verify_exhibit(self.entries(), "EV-001"), [])

    def test_cli_exhibit_check_uses_the_keys_file(self):
        main(["--log", self.log, "add", self.f, "--actor", "Akshay", "--reason", "seized",
              "--sign", self.keyfile, "--case", "CR-1"])
        self.assertEqual(main(["--log", self.log, "verify", "--exhibit", "EV-001"]), 0)
        self.rewrite(self.entries())
        self.assertEqual(main(["--log", self.log, "verify", "--exhibit", "EV-001"]), 1)

    def test_cli_exhibit_check_needs_keys_when_signatures_are_required(self):
        main(["--log", self.log, "add", self.f, "--actor", "Akshay", "--reason", "seized",
              "--sign", self.keyfile])
        os.remove(self.keys)
        self.assertEqual(main(["--log", self.log, "verify", "--exhibit", "EV-001",
                               "--require-signatures"]), 2)


class TestReport(Base):
    def test_report_says_when_signatures_are_not_checked(self):
        self.add_signed()
        text = build_report(self.entries())
        self.assertIn("Signatures: 1 of 1 entries signed (not checked here", text)

    def test_report_says_all_valid_when_checked(self):
        self.add_signed()
        text = build_report(self.entries(), None, None, signing.load_keys(self.keys))
        self.assertIn("Signatures: 1 of 1 entries signed, all valid", text)

    def test_report_lists_signature_problems(self):
        self.add_signed()
        rows = self.entries()
        rows[0]["reason"] = "changed"
        rows[0]["entry_hash"] = core.compute_entry_hash(rows[0])
        text = build_report(rows, None, None, signing.load_keys(self.keys))
        self.assertIn("problem", text)

    def test_signed_by_column_appears(self):
        self.add_signed()
        text = build_report(self.entries())
        self.assertIn("Signed by", text)


if __name__ == "__main__":
    unittest.main()
