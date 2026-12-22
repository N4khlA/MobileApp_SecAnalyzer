"""Coverage tracking: a file that is not analysed must never disappear silently."""

import io
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from masa import apk as apk_mod  # noqa: E402
from masa import archive, coverage, jsbundle  # noqa: E402
from masa import ipa as ipa_mod  # noqa: E402
from masa.apk import analyze_apk  # noqa: E402
from masa.cli import EXIT_ERROR, EXIT_GATE, EXIT_OK, gate, main  # noqa: E402
from masa.ipa import analyze_ipa  # noqa: E402
from masa.report import (build_report, build_sarif,  # noqa: E402
                         console_summary, coverage_lines)
from masa.report import _html, _md  # noqa: E402
from masa.samples import build_apk, build_ipa, make_hermes  # noqa: E402

# Offsets of fields in the zip local file header and central directory entry.
LOCAL_FLAGS, LOCAL_METHOD, LOCAL_SIZE = 6, 8, 22
CENTRAL_FLAGS, CENTRAL_METHOD, CENTRAL_SIZE = 8, 10, 24


def _entry_offsets(raw, name):
    """Return (central_dir_offset, local_header_offset) for an entry."""
    pos = 0
    while True:
        cd = raw.find(b"PK\x01\x02", pos)
        if cd < 0:
            raise KeyError(name)
        nlen = struct.unpack("<H", raw[cd + 28:cd + 30])[0]
        if raw[cd + 46:cd + 46 + nlen] == name.encode():
            return cd, struct.unpack("<I", raw[cd + 42:cd + 46])[0]
        pos = cd + 4


def _patch(path, name, central_field, local_field, fmt, value):
    raw = bytearray(open(path, "rb").read())
    cd, lo = _entry_offsets(raw, name)
    size = struct.calcsize(fmt)
    raw[cd + central_field:cd + central_field + size] = struct.pack(fmt, value)
    raw[lo + local_field:lo + local_field + size] = struct.pack(fmt, value)
    open(path, "wb").write(raw)


def _corrupt_data(path, name):
    """Overwrite the start of an entry's deflate stream with an invalid block."""
    raw = bytearray(open(path, "rb").read())
    _cd, lo = _entry_offsets(raw, name)
    nlen, xlen = struct.unpack("<HH", raw[lo + 26:lo + 30])
    start = lo + 30 + nlen + xlen
    raw[start:start + 4] = b"\xff\xff\xff\xff"
    open(path, "wb").write(raw)


def _quiet(fn, *args, **kwargs):
    with redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


def _skipped(result):
    return {i["file"]: i for i in result.coverage.to_dict()["skipped"]}


def _from_file(result, name):
    return [f for f in result.findings if f.file == name]


class _Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="masa_cov_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.apk = build_apk(self.tmp)

    def copy(self, name):
        dst = os.path.join(self.tmp, name)
        shutil.copy(self.apk, dst)
        return dst


class TestCleanScan(_Fixture):
    def test_intact_apk_is_complete(self):
        result = _quiet(analyze_apk, self.apk, use_decompiler=False)
        cov = result.coverage.to_dict()
        self.assertTrue(cov["complete"])
        self.assertEqual(cov["skipped"], [])
        self.assertEqual(cov["files_seen"], 7)

    def test_intact_ipa_is_complete(self):
        ipa = build_ipa(self.tmp)
        result = _quiet(analyze_ipa, ipa)
        self.assertTrue(result.coverage.complete)


class TestDamagedEntries(_Fixture):
    def test_forged_size_is_recorded_not_dropped(self):
        baseline = _quiet(analyze_apk, self.apk, use_decompiler=False)
        path = self.copy("forged.apk")
        _patch(path, "classes.dex", CENTRAL_SIZE, LOCAL_SIZE, "<I", 1)
        result = _quiet(analyze_apk, path, use_decompiler=False)

        self.assertTrue(_from_file(baseline, "classes.dex"))
        self.assertFalse(_from_file(result, "classes.dex"))
        self.assertFalse(result.coverage.complete)
        item = _skipped(result)["classes.dex"]
        self.assertEqual(item["reason"], coverage.UNREADABLE)
        self.assertIn("BadZipFile", item["detail"])

    def test_corrupt_deflate_stream_does_not_abort_scan(self):
        path = self.copy("corrupt.apk")
        _corrupt_data(path, "classes.dex")
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertIn("error", _skipped(result)["classes.dex"]["detail"])
        self.assertTrue(result.findings)

    def test_encrypted_entry(self):
        path = self.copy("encrypted.apk")
        _patch(path, "assets/config.json", CENTRAL_FLAGS, LOCAL_FLAGS, "<H", 1)
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertIn("RuntimeError",
                      _skipped(result)["assets/config.json"]["detail"])

    def test_unsupported_compression(self):
        path = self.copy("method99.apk")
        _patch(path, "res/values/strings.xml", CENTRAL_METHOD, LOCAL_METHOD,
               "<H", 99)
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertIn("NotImplementedError",
                      _skipped(result)["res/values/strings.xml"]["detail"])

    def test_oversized_archive_is_still_an_error(self):
        with mock.patch.object(archive, "MAX_ENTRY_SIZE", 64):
            with self.assertRaises(ValueError):
                _quiet(analyze_apk, self.apk, use_decompiler=False)


class TestSizeLimits(_Fixture):
    def _apk_with(self, name, data):
        path = os.path.join(self.tmp, "extra.apk")
        shutil.copy(self.apk, path)
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr(name, data)
        return path

    def test_oversized_text_file(self):
        path = self._apk_with("assets/bundle.js", b"var k = 1;\n" * 200)
        with mock.patch.object(apk_mod, "MAX_TEXT_SIZE", 1024), \
                mock.patch.object(jsbundle, "MAX_SCRIPT_SIZE", 1024):
            result = _quiet(analyze_apk, path, use_decompiler=False)
        item = _skipped(result)["assets/bundle.js"]
        self.assertEqual(item["reason"], coverage.TOO_LARGE)
        self.assertIn("text scan limit", item["detail"])

    def test_oversized_unknown_text_file(self):
        path = self._apk_with("assets/blob.cfg2", b"key=value\n" * 200)
        with mock.patch.object(apk_mod, "MAX_TEXT_SIZE", 1024):
            result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertIn("assets/blob.cfg2", _skipped(result))

    def test_opaque_binary_is_not_a_gap(self):
        path = self._apk_with("assets/model.bin", b"\x00\x01" * 2048)
        with mock.patch.object(apk_mod, "MAX_TEXT_SIZE", 1024):
            result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertNotIn("assets/model.bin", _skipped(result))

    def test_ipa_oversized_text_file(self):
        ipa = build_ipa(self.tmp)
        with zipfile.ZipFile(ipa, "a") as zf:
            zf.writestr("Payload/VulnBank.app/main.jsbundle",
                        b"var k = 1;\n" * 200)
        with mock.patch.object(ipa_mod, "MAX_TEXT_SIZE", 1024), \
                mock.patch.object(jsbundle, "MAX_SCRIPT_SIZE", 1024):
            result = _quiet(analyze_ipa, ipa)
        self.assertEqual(
            _skipped(result)["Payload/VulnBank.app/main.jsbundle"]["reason"],
            coverage.TOO_LARGE)


class TestFallbackScans(_Fixture):
    def test_invalid_dex_is_degraded_and_still_scanned(self):
        path = os.path.join(self.tmp, "baddex.apk")
        with zipfile.ZipFile(self.apk) as src, \
                zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as dst:
            for info in src.infolist():
                data = src.read(info)
                if info.filename == "classes.dex":
                    data = b"NOTDEX" + b"\x00" * 10 + b"AKIAIOSFODNN7EXAMPLE\x00"
                dst.writestr(info, data)
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertTrue(result.coverage.complete)
        self.assertEqual([d["file"] for d in result.coverage.degraded],
                         ["classes.dex"])
        self.assertTrue(_from_file(result, "classes.dex"))

    def test_malformed_native_library_does_not_stop_the_scan(self):
        from masa.native import analyze_binary
        from masa.samples import make_elf64
        good = make_elf64(b"AKIAIOSFODNN7EXAMPLE\0", imports=("strcpy",))
        far = bytearray(good)
        struct.pack_into("<Q", far, 40, 2 ** 64 - 8)  # section table offset
        path = os.path.join(self.tmp, "bad_so.apk")
        shutil.copy(self.apk, path)
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr("lib/arm64-v8a/libfar.so", bytes(far))
            zf.writestr("lib/arm64-v8a/libcut.so", good[:40])
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertTrue(_from_file(result, "classes.dex"))
        self.assertIn("SEC-001", [f.rule.id for f in _from_file(
            result, "lib/arm64-v8a/libfar.so")])
        self.assertIn("lib/arm64-v8a/libcut.so",
                      [d["file"] for d in result.coverage.degraded])
        for magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                      b"\xca\xfe\xba\xbe"):
            for size in (4, 7, 12, 27):
                analyze_binary(magic.ljust(size, b"\1"), "Payload/A.app/A")

    def test_hermes_string_table(self):
        long = "x" * 300 + "http://api.insecure-bank.com/v1"
        strings = ["setItem", "AKIAIOSFODNN7EXAMPLE", "mot de passé", long]
        self.assertEqual(jsbundle.hermes_strings(make_hermes(strings)),
                         strings)
        self.assertIsNone(jsbundle.hermes_strings(make_hermes(strings)[:150]))
        # static_h (12-byte function headers), with enough functions that a
        # 16-byte guess would land inside the string table
        self.assertEqual(jsbundle.hermes_strings(make_hermes(
            strings, functions=40, version=98, func_header_size=12)), strings)

    def test_hermes_bundle_is_scanned_and_noted(self):
        name = "assets/index.android.bundle"
        path = os.path.join(self.tmp, "rn.apk")
        shutil.copy(self.apk, path)
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr(name, make_hermes(["AKIAIOSFODNN7EXAMPLE"]))
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertTrue(result.coverage.complete)
        self.assertIn("Hermes", {d["file"]: d["detail"] for d in
                                 result.coverage.degraded}[name])
        self.assertEqual([f.rule.id for f in _from_file(result, name)],
                         ["SEC-001"])

    def test_broken_hermes_falls_back_to_raw_strings(self):
        name = "assets/index.android.bundle"
        path = os.path.join(self.tmp, "rn.apk")
        shutil.copy(self.apk, path)
        blob = bytearray(make_hermes(["AKIAIOSFODNN7EXAMPLE"]))
        struct.pack_into("<I", blob, 60, 10 ** 6)  # storage past the end
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr(name, bytes(blob))
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertIn("raw strings", {d["file"]: d["detail"] for d in
                                      result.coverage.degraded}[name])
        self.assertTrue(_from_file(result, name))

    def test_minified_bundle_is_scanned_past_the_text_limit(self):
        name = "assets/index.android.bundle"
        path = os.path.join(self.tmp, "rn.apk")
        shutil.copy(self.apk, path)
        locales = "".join(
            '__d(function(){m.exports={login:"Anmelden",password:"%s",'
            'hint:"%s"}});\n' % (w, "x" * 300) for w in
            ("Passwort", "Senha", "Parola", "Geslo", "Lozinka"))
        code = ("var a=1;" * 60 + 'fetch("http://api.insecure-bank.com/v1");'
                + "var b=2;" * 60 + "\n")
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr(name, locales + code)
        with mock.patch.object(apk_mod, "MAX_TEXT_SIZE", 1024):
            result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertNotIn(name, _skipped(result))
        hits = _from_file(result, name)
        # the five locale lines are a translation table, not passwords
        self.assertEqual([f.rule.id for f in hits if f.rule.id.startswith(
            "NET-001")], ["NET-001"])
        self.assertFalse([f for f in hits if f.rule.id == "SEC-009"])
        snippet = [f.snippet for f in hits if f.rule.id == "NET-001"][0]
        self.assertIn("insecure-bank.com", snippet)

    def test_paired_source_map_is_skipped_orphan_is_scanned(self):
        path = os.path.join(self.tmp, "maps.apk")
        shutil.copy(self.apk, path)
        leak = b'{"sourcesContent":["var k = \\"AKIAIOSFODNN7EXAMPLE\\";"]}'
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr("assets/www/app.js", b"var a=1;")
            zf.writestr("assets/www/app.js.map", leak + b" " * 4096)
            zf.writestr("assets/www/lost.js.map", leak)
        with mock.patch.object(apk_mod, "MAX_TEXT_SIZE", 1024):
            result = _quiet(analyze_apk, path, use_decompiler=False)
        # the paired map is neither scanned nor reported as a coverage gap
        self.assertNotIn("assets/www/app.js.map", _skipped(result))
        self.assertFalse(_from_file(result, "assets/www/app.js.map"))
        self.assertTrue(_from_file(result, "assets/www/lost.js.map"))

    def test_file_provider_root_path_in_a_renamed_resource(self):
        from masa.samples import compile_xml
        path = os.path.join(self.tmp, "fp.apk")
        shutil.copy(self.apk, path)
        with zipfile.ZipFile(path, "a") as zf:
            # resource shrinking renames res/xml/provider_paths.xml
            zf.writestr("res/zz.xml", compile_xml(
                '<paths><root-path name="root" path="/"/></paths>'))
            zf.writestr("res/xml/ok_paths.xml", compile_xml(
                '<paths><files-path name="shared" path="shared/"/></paths>'))
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertEqual([f.file for f in result.findings
                          if f.rule.id == "CFG-010"], ["res/zz.xml"])

    def test_cordova_app_config_is_checked_and_reported(self):
        from masa.samples import compile_xml
        path = os.path.join(self.tmp, "cordova.apk")
        shutil.copy(self.apk, path)
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr("assets/www/cordova.js", b"var cordova = {};")
            # aapt compiles config.xml (no namespace on these attributes)
            # and resource shrinking renames it, as in Acode (res/ZW.xml)
            zf.writestr("res/ZW.xml", compile_xml(
                '<widget><access origin="*"/>'
                '<allow-navigation href="*"/></widget>'))
        result = _quiet(analyze_apk, path, use_decompiler=False)
        ids = {f.rule.id: f.file for f in result.findings}
        self.assertEqual(ids.get("CFG-011"), "res/ZW.xml")
        self.assertEqual(ids.get("CFG-012"), "res/ZW.xml")
        data = build_report(result)
        self.assertEqual([fw["name"] for fw in data["coverage"]["frameworks"]],
                         ["Cordova"])
        for text in ("\n".join(coverage_lines(data)), _md(data), _html(data)):
            self.assertIn("Framework: Cordova", text)
        self.assertEqual(build_sarif(data)["runs"][0]["properties"]
                         ["coverage"]["frameworks"], ["Cordova"])

    def test_hybrid_web_app_without_csp(self):
        path = os.path.join(self.tmp, "csp.apk")
        shutil.copy(self.apk, path)
        page = b"<html><head><title>x</title></head><body></body></html>"
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr("assets/www/cordova.js", b"")
            zf.writestr("assets/www/index.html", page)
            # a plugin's own page is not the app's entry page
            zf.writestr("assets/www/plugins/p/www/index.html", page)
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertEqual([f.file for f in result.findings
                          if f.rule.id == "CFG-014"], ["assets/www/index.html"])

    def test_hybrid_web_app_with_csp(self):
        path = os.path.join(self.tmp, "csp-ok.apk")
        shutil.copy(self.apk, path)
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr("assets/capacitor.config.json", b'{"appId": "x"}')
            zf.writestr("assets/public/index.html", (
                b'<html><head><meta http-equiv="Content-Security-Policy" '
                b"content=\"default-src 'self'\"></head></html>"))
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertNotIn("CFG-014", {f.rule.id for f in result.findings})

    def test_cordova_config_without_access_is_checked(self):
        from masa.samples import compile_xml
        path = os.path.join(self.tmp, "nav.apk")
        shutil.copy(self.apk, path)
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr("res/a1.xml", compile_xml(
                '<widget><allow-navigation href="*"/></widget>'))
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertIn("CFG-011", {f.rule.id for f in result.findings})

    def test_capacitor_config_is_checked(self):
        path = os.path.join(self.tmp, "cap.apk")
        shutil.copy(self.apk, path)
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr("assets/public/cordova.js", b"")
            zf.writestr("assets/capacitor.config.json", json.dumps({
                "appId": "com.example.app", "server": {"cleartext": True},
                "android": {"webContentsDebuggingEnabled": True}}))
        result = _quiet(analyze_apk, path, use_decompiler=False)
        ids = {f.rule.id for f in result.findings}
        self.assertTrue({"NET-019", "CFG-013"} <= ids)
        self.assertEqual([fw["name"] for fw in result.coverage.frameworks],
                         ["Capacitor"])

    def test_native_app_names_no_framework(self):
        result = _quiet(analyze_apk, self.apk, use_decompiler=False)
        self.assertEqual(build_report(result)["coverage"]["frameworks"], [])

    def test_unrecognised_so_is_scanned_as_strings(self):
        path = os.path.join(self.tmp, "badso.apk")
        shutil.copy(self.apk, path)
        name = "lib/arm64-v8a/libhidden.so"
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr(name, b"\x00\x00JUNK\x00AKIAIOSFODNN7EXAMPLE\x00")
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertIn(name, [d["file"] for d in result.coverage.degraded])
        self.assertTrue(_from_file(result, name))


class TestDirectoryInput(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="masa_tree_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        with open(os.path.join(self.tmp, "AndroidManifest.xml"), "w") as fh:
            fh.write('<manifest package="com.example.tree"/>')
        with open(os.path.join(self.tmp, "big.js"), "wb") as fh:
            fh.write(b"x" * 4096)
        with open(os.path.join(self.tmp, "icon.png"), "wb") as fh:
            fh.write(b"\x89PNG" + b"\x00" * 8192)

    def test_file_over_limit_is_recorded(self):
        cov = coverage.Coverage()
        files = archive.read_tree(self.tmp, cov, max_size=1024)
        self.assertNotIn("big.js", files)
        self.assertEqual([i["file"] for i in cov.skipped], ["big.js"])
        self.assertEqual(cov.skipped[0]["reason"], coverage.TOO_LARGE)

    def test_media_is_ignored_not_recorded(self):
        cov = coverage.Coverage()
        files = archive.read_tree(self.tmp, cov)
        self.assertNotIn("icon.png", files)
        self.assertEqual(cov.files_seen, 3)
        self.assertTrue(cov.complete)

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0,
                     "root can read any file")
    def test_unreadable_file_is_recorded(self):
        secret = os.path.join(self.tmp, "secret.xml")
        with open(secret, "w") as fh:
            fh.write("<x/>")
        os.chmod(secret, 0)
        self.addCleanup(os.chmod, secret, 0o600)
        cov = coverage.Coverage()
        archive.read_tree(self.tmp, cov)
        self.assertEqual(
            {i["file"]: i["reason"] for i in cov.skipped}["secret.xml"],
            coverage.UNREADABLE)


class TestReports(_Fixture):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.mkdtemp(prefix="masa_cov_report_")
        cls.addClassCleanup(shutil.rmtree, tmp, ignore_errors=True)
        path = build_apk(tmp)
        _patch(path, "classes.dex", CENTRAL_SIZE, LOCAL_SIZE, "<I", 1)
        result = _quiet(analyze_apk, path, use_decompiler=False)
        cls.report = build_report(result, {"path": path})
        clean_dir = os.path.join(tmp, "clean")
        os.makedirs(clean_dir)
        clean = _quiet(analyze_apk, build_apk(clean_dir), use_decompiler=False)
        cls.clean = build_report(clean, {})

    def test_json(self):
        cov = json.loads(json.dumps(self.report))["coverage"]
        self.assertFalse(cov["complete"])
        self.assertEqual(cov["files_skipped"], 1)

    def test_console(self):
        text = console_summary(self.report)
        self.assertIn("Coverage: INCOMPLETE - 1 of 7 files", text)
        self.assertIn("not analysed: classes.dex", text)
        self.assertIn("Coverage: complete", console_summary(self.clean))

    def test_markdown(self):
        md = _md(self.report)
        self.assertIn("> **Incomplete scan.**", md)
        self.assertIn("| `classes.dex` | unreadable |", md)
        self.assertNotIn("Incomplete scan", _md(self.clean))

    def test_html(self):
        html = _html(self.report)
        self.assertIn('<section class="warn"><h3>Incomplete scan</h3>', html)
        self.assertIn("<code>classes.dex</code>", html)
        self.assertNotIn("Incomplete scan", _html(self.clean))

    def test_sarif(self):
        run = build_sarif(self.report)["runs"][0]
        notes = run["invocations"][0]["toolExecutionNotifications"]
        self.assertEqual(notes[0]["level"], "warning")
        self.assertEqual(notes[0]["locations"][0]["physicalLocation"]
                         ["artifactLocation"]["uri"], "classes.dex")
        self.assertFalse(run["properties"]["coverage"]["complete"])
        clean_run = build_sarif(self.clean)["runs"][0]
        self.assertNotIn("toolExecutionNotifications",
                         clean_run["invocations"][0])

    def test_report_without_coverage_attribute(self):
        result = _quiet(analyze_apk, self.apk, use_decompiler=False)
        del result.coverage
        self.assertTrue(build_report(result, {})["coverage"]["complete"])


class TestExitCodes(_Fixture):
    def _run(self, *argv):
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, err.getvalue()

    def _forged(self):
        path = self.copy("forged.apk")
        _patch(path, "classes.dex", CENTRAL_SIZE, LOCAL_SIZE, "<I", 1)
        return path

    def test_clean_run(self):
        self.assertEqual(self._run("analyze", self.apk, "--no-decompile")[0],
                         EXIT_OK)

    def test_gate_findings(self):
        code, err = self._run("analyze", self.apk, "--no-decompile",
                              "--fail-on", "high")
        self.assertEqual(code, EXIT_GATE)
        self.assertIn("at or above high", err)

    def test_incomplete_without_strict_passes(self):
        self.assertEqual(self._run("analyze", self._forged(),
                                   "--no-decompile")[0], EXIT_OK)

    def test_strict_fails_incomplete_scan(self):
        code, err = self._run("analyze", self._forged(), "--no-decompile",
                              "--strict")
        self.assertEqual(code, EXIT_GATE)
        self.assertIn("scan incomplete: 1 file(s) not analysed", err)

    def test_strict_passes_complete_scan(self):
        self.assertEqual(self._run("analyze", self.apk, "--no-decompile",
                                   "--strict")[0], EXIT_OK)

    def test_usage_error_is_distinct_from_gate(self):
        self.assertEqual(self._run("analyze", "--bogus")[0], EXIT_ERROR)
        self.assertNotEqual(EXIT_ERROR, EXIT_GATE)

    def test_missing_input(self):
        code, err = self._run("analyze", os.path.join(self.tmp, "nope.apk"))
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error:", err)

    def test_no_command(self):
        self.assertEqual(self._run()[0], EXIT_ERROR)

    def test_gate_reports_both_reasons(self):
        report = {"findings": [{"severity": "critical"}],
                  "coverage": {"complete": False, "files_skipped": 2}}
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(gate(report, "critical", strict=True), EXIT_GATE)
        self.assertEqual(err.getvalue().count("gate failed"), 2)


class TestLibraryNoise(_Fixture):
    def test_maven_metadata_urls_are_not_the_apps(self):
        pom = "META-INF/maven/com.example/lib/pom.xml"
        other = "META-INF/services/config.xml"
        text = ("<project><link>http://docs.example-lib.org/</link>\n"
                "<link>https://errorprone.info/api/latest/</link>\n"
                "<key>AKIAIOSFODNN7EXAMPLE</key></project>")
        path = self.copy("maven.apk")
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr(pom, text)
            zf.writestr(other, text)
        result = _quiet(analyze_apk, path, use_decompiler=False)
        # a secret there is still a secret
        self.assertEqual({f.rule.id for f in _from_file(result, pom)},
                         {"SEC-001"})
        self.assertLessEqual({"NET-001", "NET-010", "SEC-001"},
                             {f.rule.id for f in _from_file(result, other)})

    def test_a_bundled_library_is_reported_once_per_dex(self):
        from masa.samples import make_dex
        classes = ["Lorg/apache/http/client/HttpClient;",
                   "Lorg/apache/http/conn/ClientConnectionManager;",
                   "Lorg/apache/http/impl/client/DefaultHttpClient;"]
        path = self.copy("apache.apk")
        with zipfile.ZipFile(path, "a") as zf:
            zf.writestr("classes2.dex", make_dex(classes))
            zf.writestr("classes3.dex", make_dex(classes[:1]))
        result = _quiet(analyze_apk, path, use_decompiler=False)
        self.assertEqual([f.file for f in result.findings
                          if f.rule.id == "SCP-002"
                          and f.file != "classes.dex"],
                         ["classes2.dex", "classes3.dex"])


class TestManifestDuplicates(_Fixture):
    def test_structured_finding_is_not_repeated_by_text_scan(self):
        result = _quiet(analyze_apk, self.apk, use_decompiler=False)
        debuggable = [f.file for f in result.findings if f.rule.id == "CFG-004"]
        self.assertEqual(debuggable, ["AndroidManifest.xml"])


class TestHumanSize(unittest.TestCase):
    def test_units(self):
        self.assertEqual(coverage.human_size(512), "512 bytes")
        self.assertEqual(coverage.human_size(8 * 1024 * 1024), "8 MiB")
        self.assertEqual(coverage.human_size(1536), "1.5 KiB")
        self.assertEqual(coverage.human_size(3 * 1024 ** 3), "3 GiB")




class TestFrameworks(unittest.TestCase):
    def test_detect_by_shipped_files(self):
        from masa.framework import detect
        cases = {
            "Flutter": ["lib/arm64-v8a/libapp.so",
                        "lib/arm64-v8a/libflutter.so"],
            "React Native": ["assets/index.android.bundle"],
            "Cordova": ["assets/www/cordova.js", "res/xml/config.xml"],
            "Xamarin/.NET": ["lib/arm64-v8a/libmonodroid.so"],
            "Unity": ["lib/arm64-v8a/libil2cpp.so"],
            # Capacitor ships cordova.js for its plugin layer
            "Capacitor": ["assets/capacitor.config.json",
                          "assets/public/cordova.js"],
        }
        for name, paths in cases.items():
            with self.subTest(name):
                self.assertEqual([f["name"] for f in detect(paths)], [name])
        ios = ["Payload/R.app/Frameworks/Flutter.framework/Flutter"]
        self.assertEqual([f["name"] for f in detect(ios)], ["Flutter"])
        self.assertEqual(detect(["classes.dex", "res/xml/config.xml"]), [])

    def test_dart_snapshot_end_to_end(self):
        from masa.native import analyze_binary
        from masa.samples import make_elf64
        names = ["_kDartSnapshotText", "_kDartSnapshotData"]   # Flutter 3.x
        info, found = analyze_binary(make_elf64(b"\0" * 64, exports=names),
                                     "lib/arm64-v8a/libapp.so")
        self.assertTrue(info["dart_aot"])
        # canary and RELRO checks don't apply (the helper's ELF still has an
        # executable stack, so NAT-008 stays)
        self.assertFalse({"NAT-007", "NAT-009"} & {f.rule.id for f in found})
        # the engine names the same symbols but imports libc: still C code
        info, found = analyze_binary(
            make_elf64(b"\0" * 64, imports=["malloc"], exports=names),
            "lib/arm64-v8a/libflutter.so")
        self.assertFalse(info["dart_aot"])
        self.assertIn("NAT-009", {f.rule.id for f in found})

    def test_dart_snapshot_skips_c_hardening_checks(self):
        from masa.native import is_dart_aot
        snap = ["_kDartVMSnapshotData", "_kDartIsolateSnapshotInstructions"]
        self.assertTrue(is_dart_aot(snap, []))
        # the Flutter engine names the symbols to load them, and imports libc
        self.assertFalse(is_dart_aot(snap, ["malloc", "free"]))
        self.assertFalse(is_dart_aot(["main"], []))
        self.assertTrue(is_dart_aot(snap))              # Mach-O: no imports
        self.assertFalse(is_dart_aot(snap + ["_malloc"]))


if __name__ == "__main__":
    unittest.main()
