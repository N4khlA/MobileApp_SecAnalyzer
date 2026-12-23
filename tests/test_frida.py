"""The Frida script masa writes from its findings."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from masa import frida  # noqa: E402
from masa.cli import main  # noqa: E402
from masa.rules import BY_ID  # noqa: E402
from masa.models import Finding  # noqa: E402


def _f(rid, where="com.example.Crypto.encrypt"):
    return Finding(BY_ID[rid], file="classes.dex", snippet=where,
                   evidence_type="bytecode", extra={"method": where})


class FridaTest(unittest.TestCase):

    def check_js(self, text):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
            fh.write(text)
        self.addCleanup(os.unlink, fh.name)
        proc = subprocess.run([node, "--check", fh.name], capture_output=True,
                              text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_android_hooks_only_what_was_found(self):
        js = frida.script([_f("CRY-005"), _f("CRY-002"), _f("STO-001")],
                          "android")
        self.assertIn("javax.crypto.Cipher", js)
        self.assertIn("java.security.MessageDigest", js)
        self.assertIn("putString", js)
        self.assertNotIn("rawQuery", js)
        self.assertEqual(js.count("hook_cipher("), 2)   # defined once, called once
        self.assertIn("com.example.Crypto.encrypt", js)  # the finding, as context
        self.check_js(js)

    def test_ios_hooks(self):
        js = frida.script([_f("CRY-008"), _f("STO-006"), _f("NET-001")], "ios")
        for api in ("CCCrypt", "NSUserDefaults", "URLWithString:"):
            self.assertIn(api, js)
        self.assertNotIn("Java.perform", js)
        self.check_js(js)

    def test_biometric_and_webview_hooks(self):
        self.assertIn("evaluatePolicy", frida.script([_f("ATH-003")], "ios"))
        self.assertIn("WKWebView", frida.script([_f("NET-018")], "ios"))
        self.assertIn("BiometricPrompt",
                      frida.script([_f("ATH-003")], "android"))

    def test_nothing_to_hook(self):
        self.assertIsNone(frida.script([_f("BIN-003")], "android"))

    def test_every_hook_is_valid_javascript(self):
        for platform in ("android", "ios"):
            found = [_f(rid) for rid in frida.RULES[platform]]
            with self.subTest(platform):
                self.check_js(frida.script(found, platform))

    def test_cli_writes_the_script(self):
        from masa.samples import build_apk
        tmp = tempfile.mkdtemp(prefix="masa_frida_")
        self.addCleanup(shutil.rmtree, tmp, True)
        out = os.path.join(tmp, "hooks.js")
        with open(os.devnull, "w") as null:
            stdout, sys.stdout = sys.stdout, null
            try:
                main(["analyze", build_apk(tmp), "--no-decompile",
                      "--frida", out])
            finally:
                sys.stdout = stdout
        with open(out) as fh:
            self.assertIn("Java.perform", fh.read())


if __name__ == "__main__":
    unittest.main()
