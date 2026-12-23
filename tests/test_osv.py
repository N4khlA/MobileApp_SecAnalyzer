"""The opt-in OSV lookup of an app's library versions (no network here)."""

import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from masa import osv  # noqa: E402
from masa.rules import BY_ID  # noqa: E402

LIBS = [{"name": "com.squareup.okhttp3:okhttp", "version": "3.8.0"},
        {"name": "androidx.core:core", "version": "1.13.0"}]


class FakeOpener:
    def __init__(self, answer=None, error=None):
        self.answer, self.error, self.sent = answer, error, None

    def __call__(self, request, timeout):
        if self.error:
            raise self.error
        self.sent = json.loads(request.data)
        self.url = request.full_url
        return io.BytesIO(json.dumps(self.answer).encode())


class OsvTest(unittest.TestCase):

    def test_asks_for_exact_versions_and_reports_known_vulnerabilities(self):
        opener = FakeOpener({"results": [
            {"vulns": [{"id": "GHSA-w33c-445m-f8w7"}, {"id": "CVE-2023-0833"}]},
            {}]})
        findings, note = osv.check(LIBS, BY_ID, opener=opener)
        self.assertEqual(opener.url, osv.API)
        self.assertEqual(opener.sent["queries"][0], {
            "package": {"ecosystem": "Maven",
                        "name": "com.squareup.okhttp3:okhttp"},
            "version": "3.8.0"})
        self.assertEqual([f.rule.id for f in findings], ["SCP-005"])
        self.assertEqual(findings[0].snippet,
                         "com.squareup.okhttp3:okhttp 3.8.0: "
                         "CVE-2023-0833, GHSA-w33c-445m-f8w7")
        self.assertIn("2 libraries", note)

    def test_offline_is_a_note_not_a_crash(self):
        findings, note = osv.check(LIBS, BY_ID,
                                   opener=FakeOpener(error=OSError("no route")))
        self.assertEqual(findings, [])
        self.assertIn("OSV lookup failed", note)

    def test_nothing_to_ask(self):
        self.assertEqual(osv.check([], BY_ID, opener=FakeOpener()), ([], None))

    def test_cli_flag(self):
        import tempfile
        import shutil
        from contextlib import redirect_stdout
        from unittest import mock
        from masa.cli import main
        from tests.test_detection import manifest
        root = tempfile.mkdtemp(prefix="masa_osv_")
        self.addCleanup(shutil.rmtree, root, True)
        for rel, text in {"AndroidManifest.xml": manifest(""),
                          "META-INF/com.squareup.okhttp3_okhttp.version":
                              "3.8.0"}.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)) or root,
                        exist_ok=True)
            with open(os.path.join(root, rel), "w") as fh:
                fh.write(text)
        opener = FakeOpener({"results": [{"vulns": [{"id": "CVE-2023-0833"}]}]})
        with mock.patch("urllib.request.urlopen", opener), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(main(["analyze", root, "--no-decompile", "--osv",
                                   "--fail-on", "high"]), 1)
        self.assertEqual(opener.sent["queries"][0]["version"], "3.8.0")
        with mock.patch("urllib.request.urlopen", opener), \
                redirect_stdout(io.StringIO()):
            opener.sent = None
            main(["analyze", root, "--no-decompile"])
        self.assertIsNone(opener.sent)          # nothing sent without --osv


if __name__ == "__main__":
    unittest.main()
