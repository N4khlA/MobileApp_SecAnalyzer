"""masa diff: what changed between two versions of an app."""

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from masa import diff  # noqa: E402
from masa.apk import analyze_apk  # noqa: E402
from masa.cli import main  # noqa: E402
from tests.test_detection import TempTreeMixin  # noqa: E402

V1 = ('<?xml version="1.0"?>\n'
      '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
      'package="com.example.app">\n'
      '  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>\n'
      '%s\n  <application android:allowBackup="false">\n%s\n'
      '  </application>\n</manifest>\n')
INTERNET = '  <uses-permission android:name="android.permission.INTERNET"/>'
CAMERA = '  <uses-permission android:name="android.permission.CAMERA"/>'
MAIN = '    <activity android:name=".Main" android:exported="true"/>'
SHARE = '    <receiver android:name=".Share" android:exported="true"/>'
CODE = ('package com.example.app;\nclass Api {\n'
        '  String base = "https://api.example-bank.com/v1/accounts?key=1";\n%s}\n')
HTTP = '  String old = "http://legacy.example-bank.com/login";\n'


class DiffTest(TempTreeMixin, unittest.TestCase):

    def app(self, perms, comps, code):
        return self.make_tree({
            "AndroidManifest.xml": V1 % (perms, comps),
            "src/main/java/com/example/app/Api.java": CODE % code})

    def setUp(self):
        self.old = self.app(INTERNET, MAIN, HTTP)
        self.new = self.app(INTERNET + "\n" + CAMERA, MAIN + "\n" + SHARE, "")

    def test_compare_two_versions(self):
        old = diff.facts(analyze_apk(self.old, use_decompiler=False))
        new = diff.facts(analyze_apk(self.new, use_decompiler=False))
        d = diff.compare(old, new)
        self.assertEqual(d["permissions"], {
            "added": ["android.permission.CAMERA"], "removed": []})
        self.assertEqual(d["exported"], {"added": ["receiver .Share"],
                                         "removed": []})
        # endpoints without their query string, which may carry a key
        self.assertEqual(d["endpoints"]["removed"],
                         ["http://legacy.example-bank.com/login"])
        self.assertIn("https://api.example-bank.com/v1/accounts",
                      new["endpoints"])
        self.assertIn("NET-001", {f["rule"] for f in d["findings"]["fixed"]})
        self.assertNotIn("NET-001", {f["rule"] for f in d["findings"]["new"]})

    def test_ios_facts_from_the_summary(self):
        class Result:
            manifest = None
            findings = []
            summary = {"usage_descriptions": ["NSCameraUsageDescription"],
                       "url_schemes": ["bank"]}
        f = diff.facts(Result())
        self.assertEqual(f["permissions"], {"NSCameraUsageDescription"})
        self.assertEqual(f["exported"], {"URL scheme bank"})

    def test_sdks_added_and_removed(self):
        def facts(*names):
            class Result:
                manifest = None
                findings = []
                summary = {}
                sdks = [{"name": n, "category": "x"} for n in names]
            return diff.facts(Result())
        d = diff.compare(facts("Flurry", "OkHttp"), facts("OkHttp", "Adjust"))
        self.assertEqual(d["sdks"], {"added": ["Adjust"], "removed": ["Flurry"]})
        self.assertIn("+ Adjust", diff.render(d))

    def test_library_versions(self):
        def facts(*libs):
            class Result:
                manifest = None
                findings = []
                summary = {}
                libraries = [{"name": n, "version": v} for n, v in libs]
            return diff.facts(Result())
        d = diff.compare(facts(("com.squareup.okhttp3:okhttp", "3.8.0")),
                         facts(("com.squareup.okhttp3:okhttp", "4.12.0")))
        self.assertEqual(d["libraries"], {
            "added": ["com.squareup.okhttp3:okhttp 4.12.0"],
            "removed": ["com.squareup.okhttp3:okhttp 3.8.0"]})

    def test_ios_summary_names_permissions_and_schemes(self):
        import plistlib
        from masa.ipa import analyze_ipa
        info = {"CFBundleIdentifier": "com.example.app",
                "CFBundleExecutable": "App", "MinimumOSVersion": "16.0",
                "NSCameraUsageDescription": "scan cheques",
                "CFBundleURLTypes": [{"CFBundleURLSchemes": ["bank", "bank2"]}]}
        root = self.make_tree({"Payload/App.app/Info.plist":
                               plistlib.dumps(info)})
        f = diff.facts(analyze_ipa(root))
        self.assertEqual(f["permissions"], {"NSCameraUsageDescription"})
        self.assertEqual(f["exported"], {"URL scheme bank", "URL scheme bank2"})

    def test_cli_prints_and_gates_on_new_findings(self):
        out = io.StringIO()
        report = os.path.join(self.make_tree({}), "diff.json")
        with redirect_stdout(out):
            code = main(["diff", self.old, self.new, "--json", report])
        self.assertEqual(code, 0)
        self.assertIn("+ android.permission.CAMERA", out.getvalue())
        with open(report) as fh:
            self.assertEqual(json.load(fh)["permissions"]["added"],
                             ["android.permission.CAMERA"])
        # going back to v1 brings the cleartext URL back: a new medium finding
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["diff", self.new, self.old,
                                   "--fail-on-new", "medium"]), 1)


if __name__ == "__main__":
    unittest.main()
