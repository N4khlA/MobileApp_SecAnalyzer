"""Rules as data: the TOML loader, its validation, pattern-not/-inside, the
fixtures, and custom rules through the CLI."""

import io
import os
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from masa.cli import main  # noqa: E402
from masa.rules import (ALL_RULES, RuleFileError, fixture_failures,  # noqa: E402
                        load_rule_file, merge)
from masa.samples import build_apk  # noqa: E402
from masa.scanner import Scanner, _fold, anchors  # noqa: E402

GOOD = """
[[rule]]
id = "ACME-001"
title = "Internal debug host"
severity = "medium"
owasp = "M8"
cwe = "CWE-489"
pattern = 'debug\\.acme\\.internal'
pattern-not = '//\\s*allowed'
description = "A debug host ships in the build."
remediation = "Strip it from release builds."

[rule.test]
vulnerable = ['String h = "debug.acme.internal";']
safe = ['String h = "debug.acme.internal"; // allowed']
"""


class LoaderTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="masa_rules_")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def write(self, text, name="acme.toml"):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_good_file_loads_with_category_from_name(self):
        [rule] = load_rule_file(self.write(GOOD))
        self.assertEqual((rule.id, rule.category, rule.cwe),
                         ("ACME-001", "acme", "CWE-489"))
        self.assertEqual(fixture_failures([rule]), [])

    def test_validation(self):
        cases = {
            "severity": GOOD.replace('"medium"', '"urgent"'),
            "unknown key": GOOD.replace("cwe =", "cve ="),
            "bad pattern": GOOD.replace("debug\\.acme", "debug(acme"),
            "M1..M10": GOOD.replace('"M8"', '"M11"'),
            "missing": GOOD.replace('title = "Internal debug host"\n', ""),
            "ABC-123": GOOD.replace("ACME-001", "acme1"),
            "line": "[[rule]\nid = 1",
        }
        for why, text in cases.items():
            with self.subTest(why):
                with self.assertRaises(RuleFileError):
                    load_rule_file(self.write(text))

    def test_duplicate_id_is_refused(self):
        [rule] = load_rule_file(self.write(GOOD))
        with self.assertRaises(RuleFileError):
            merge(ALL_RULES, [rule, rule])

    def test_pattern_inside(self):
        text = GOOD.replace("pattern-not = '//\\s*allowed'",
                            "pattern-inside = 'release\\s*\\{[^}]*\\}'")
        [rule] = load_rule_file(self.write(text))
        hits = Scanner([rule]).scan_text(
            'debug { h = "debug.acme.internal" }\n'
            'release { h = "debug.acme.internal" }', "build.gradle", [])
        self.assertEqual([f.line for f in hits], [2])


class BuiltinTest(unittest.TestCase):
    def test_every_pattern_rule_has_passing_fixtures(self):
        self.assertEqual(fixture_failures(ALL_RULES), [])

    def test_anchors_never_hide_a_match(self):
        self.assertEqual(anchors(r"(?i)api[_-]?key\s*=\s*(\w+)"), ("api",))
        self.assertEqual(anchors(r"(?i)Cipher\.getInstance|des/"),
                         ("cipher.getinstance", "des/"))
        self.assertIsNone(anchors(r"[a-z]+\d"))  # nothing literal to require
        self.assertIsNone(anchors(r"(?i)ſecret"))  # long s folds to ASCII
        # every fixture a rule matches must contain one of its anchors
        for rule in ALL_RULES:
            a = anchors(rule.pattern) if rule.pattern else None
            for text in (rule.tests or {}).get("vulnerable", []):
                if a and text.isascii() and re.search(rule.pattern, text, re.M):
                    self.assertTrue(any(x in text.lower() for x in a), rule.id)

    def test_strings_keep_order_and_non_ascii(self):
        rule = next(r for r in ALL_RULES if r.id == "NET-001")
        strings = ["nothing", "http://exämple.com/a", "http://insecure-bank.com/b"]
        hits = Scanner([rule]).scan_strings(strings, "classes.dex", [])
        self.assertEqual([f.line for f in hits], [1, 2])

    def test_fold_keeps_every_case_insensitive_match(self):
        # an ASCII anchor must survive _fold wherever (?i) would match it
        text = "".join(chr(u) for u in range(0x80, 0x110000)
                       if not 0xD800 <= u <= 0xDFFF)
        for a in "abcdefghijklmnopqrstuvwxyz":
            for m in re.finditer(a, text, re.I):
                self.assertIn(a, _fold(m.group()), hex(ord(m.group())))

    def test_non_ascii_text_is_prefiltered_and_still_matched(self):
        rule = next(r for r in ALL_RULES if r.id == "SEC-009")
        hits = Scanner([rule]).scan_text(
            '// é\nString ſecret = "x"; String passworD = "hunter22";',
            "A.java", [])
        self.assertEqual(len(hits), 1)
        self.assertTrue(Scanner([rule]).scan_text(
            '// é\nString DB_PASSWORD = "SuperSecret1!";', "A.java", []))


class CliTest(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_custom_rule_fires_in_analyze(self):
        d = tempfile.mkdtemp(prefix="masa_custom_")
        self.addCleanup(shutil.rmtree, d, True)
        rules = os.path.join(d, "acme.toml")
        with open(rules, "w", encoding="utf-8") as fh:
            # the sample APK ships "vulnbank.db"
            fh.write(GOOD.replace("debug\\.acme\\.internal", "vulnbank\\.db"))
        code, _out, _err = self.run_cli(["analyze", build_apk(d), "-o", d,
                                         "--no-decompile", "--rules", rules])
        self.assertEqual(code, 0)
        with open(os.path.join(d, "VulnerableBank.report.json"),
                  encoding="utf-8") as fh:
            self.assertIn('"ACME-001"', fh.read())

    def test_rules_test_reports_failures(self):
        d = tempfile.mkdtemp(prefix="masa_custom_")
        self.addCleanup(shutil.rmtree, d, True)
        rules = os.path.join(d, "acme.toml")
        with open(rules, "w", encoding="utf-8") as fh:
            fh.write(GOOD.replace("// allowed']", "// nope']"))
        code, out, _err = self.run_cli(["rules", "--test", rules])
        self.assertEqual(code, 1)
        self.assertIn("FAIL ACME-001: safe fixture matched", out)
        code, out, _err = self.run_cli(["rules", "--test"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
