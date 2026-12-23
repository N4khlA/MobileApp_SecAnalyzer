"""Xamarin/.NET MAUI and Unity (Mono) assemblies (masa.dotnet)."""

import contextlib
import io
import os
import random
import shutil
import struct
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from masa import cil, dotnet  # noqa: E402
from masa.apk import analyze_apk  # noqa: E402
from masa.ipa import analyze_ipa  # noqa: E402
from masa.samples import (build_apk, build_ipa, make_assembly,  # noqa: E402
                          make_assembly_store, make_elf64,
                          make_payload_so, make_store_manifest)

KEY = "AKIAIOSFODNN7EXAMPLE"
try:
    from compression import zstd
except ImportError:
    zstd = None

# made by liblz4 (LZ4_compress_default), not by code from this project
LZ4_PLAIN = (b"http://api.insecure-bank.com/v1/login;" * 3 + b"a" * 40 +
             bytes(range(33, 64)))
LZ4_BLOCK = bytes.fromhex(
    "ff17687474703a2f2f6170692e696e7365637572652d62616e6b2e636f6d2f76312f"
    "6c6f67696e3b2600391f61010014f0102122232425262728292a2b2c2d2e2f303132"
    "333435363738393a3b3c3d3e3f")


def _lz4(data):
    """An XALZ assembly whose LZ4 block is one run of literals."""
    n = len(data)
    run = bytes([n << 4]) if n < 15 else \
        b"\xf0" + b"\xff" * ((n - 15) // 255) + bytes([(n - 15) % 255])
    return struct.pack("<4s2I", b"XALZ", 0, n) + run + data


def _data(name):
    """A compiled fixture; its C# source is tests/data/CertChecks.cs."""
    with open(os.path.join(HERE, "data", name), "rb") as fh:
        return fh.read()


class TestCode(unittest.TestCase):
    """On assemblies built by the C# compiler, optimized and debug."""

    def test_weak_crypto_calls(self):
        # tests/data/CryptoChecks.cs: "Bad" methods only
        asm = cil.Assembly(_data("CryptoChecks.dll"))
        self.assertEqual(
            [(rid, where.rsplit(".", 1)[1], text)
             for rid, where, text in cil.weak_crypto(asm)],
            [("CRY-002", "BadMd5", "MD5.Create"),
             ("CRY-002", "BadMd5Provider", "new MD5CryptoServiceProvider"),
             ("CRY-001", "BadDes", "DES.Create"),
             ("CRY-001", "BadTripleDes", "TripleDES.Create"),
             ("CRY-005", "BadEcb", "SymmetricAlgorithm.Mode = CipherMode.ECB")])

    def test_secrets_in_preferences(self):
        # tests/data/PrefChecks.cs: "Bad" methods only; a secret-named
        # flag (a bool) is no secret
        asm = cil.Assembly(_data("PrefChecks.dll"))
        self.assertEqual(
            [(where.rsplit(".", 1)[1], text)
             for where, text in cil.preference_secrets(asm)],
            [("BadEssentials", 'Preferences.Set("user_password")'),
             ("BadEditor", 'ISharedPreferencesEditor.PutString("auth_token")')])

    def test_accept_all_certificate_checks(self):
        always = " = a callback that always returns true"
        for name in ("CertChecks.dll", "CertChecksDebug.dll"):
            with self.subTest(name):
                asm = cil.Assembly(_data(name))
                self.assertEqual(asm.name, name)
                self.assertEqual(
                    [(where.rsplit(".", 1)[1], text)
                     for where, text in cil.accept_all_checks(asm)],
                    [("BadGlobalLambda",
                      "ServerCertificateValidationCallback" + always),
                     ("BadHandler",
                      "ServerCertificateCustomValidationCallback" + always),
                     ("BadNamedMethod",
                      "ServerCertificateValidationCallback" + always),
                     ("BadLogsThenAccepts",
                      "ServerCertificateValidationCallback" + always),
                     ("BadStream", "SslStream check" + always),
                     ("BadBuiltIn", "HttpClientHandler."
                      "DangerousAcceptAnyServerCertificateValidator"),
                     # no setter in sight: the delegate's type says it
                     ("BadReturned",
                      "RemoteCertificateValidationCallback" + always),
                     ("BadKept",
                      "RemoteCertificateValidationCallback" + always)])

    def test_always_true(self):
        for code, want in (
                ("172a", True),                 # return true
                ("0017 0a 2b00 06 2a", True),   # through a local
                ("162a", False),                # return false
                ("022a", False),                # return an argument
                ("022c02 172a 162a", False),    # if (a) return true; false
                ("022d01 7a 172a", False),      # if (!a) throw
                ("", False)):
            with self.subTest(code):
                self.assertIs(cil.always_true(bytes.fromhex(code)), want)

    def test_embedded_files(self):
        (name, data), = cil.Assembly(_data("CertChecks.dll")).resources()
        self.assertEqual(name, "BankApp.appsettings.json")
        self.assertIn(KEY.encode(), data)

    def test_damaged_tables_cost_only_code_and_files(self):
        pe = bytearray(_data("CertChecks.dll"))
        # the tables header follows its stream header: forge the Module count
        streams = cil.Assembly(bytes(pe)).streams
        at = bytes(pe).index(streams["#~"])
        struct.pack_into("<I", pe, at + 24, 0xFFFFFFFF)
        asm = cil.Assembly(bytes(pe))
        self.assertEqual(asm.strings(),
                         cil.Assembly(_data("CertChecks.dll")).strings())
        self.assertRaises(ValueError, asm.resources)
        self.assertRaises(ValueError, cil.accept_all_checks, asm)


class TestReader(unittest.TestCase):
    def test_literals_and_module_name(self):
        # lengths on both sides of the 1-, 2- and 4-byte length prefixes
        strings = [KEY, "", "mot de passé 你好", "x" * 63, "y" * 64,
                   "z" * 8191, "w" * 9000]
        asm = cil.Assembly(make_assembly("App.dll", strings))
        self.assertEqual(asm.name, "App.dll")
        self.assertEqual([s for s in asm.strings() if s],
                         [s for s in strings if s])

    def test_lz4_block_from_the_reference_encoder(self):
        self.assertEqual(dotnet.lz4_block(LZ4_BLOCK, len(LZ4_PLAIN)), LZ4_PLAIN)

    def test_corrupt_lz4_is_an_error_not_a_guess(self):
        size = len(LZ4_PLAIN)
        for blob, n in ((LZ4_BLOCK[:-5], size), (LZ4_BLOCK, size - 1),
                        (LZ4_BLOCK, size + 1), (b"\x10a\x09\x00", 9),
                        (b"\xff\xff", 600), (b"", 5)):
            with self.subTest(n=n, blob=blob[:4]):
                self.assertRaises(ValueError, dotnet.lz4_block, blob, n)

    def test_decoded_size_is_capped(self):
        bomb = struct.pack("<4s2I", b"XALZ", 0, 0xFFFFFFFF) + b"\x00"
        with self.assertRaisesRegex(ValueError, "256 MiB"):
            dotnet.decompress(bomb)

    def test_store_versions(self):
        pairs = [("App.dll", b"MZ one"), ("fr/App.resources.dll", b"MZ two")]
        for version in (2, 3):
            with self.subTest(version=version):
                self.assertEqual(dotnet.store_entries(
                    make_assembly_store(pairs, version), {}), pairs)
        old = make_assembly_store(pairs, 1, store_id=2)
        self.assertEqual([n for n, _d in dotnet.store_entries(old, {})],
                         ["", ""])
        names = dotnet.manifest_names(
            make_store_manifest([n for n, _d in pairs], store_id=2))
        self.assertEqual(dotnet.store_entries(old, names), pairs)

    def test_manifest_indexes_are_decimal(self):
        names = dotnet.manifest_names(
            make_store_manifest(["a%d" % i for i in range(20)]))
        self.assertEqual(names[0, 17], "a17")

    def test_unknown_or_damaged_store(self):
        good = make_assembly_store([("App.dll", b"MZ" * 40)], 3)
        future = bytearray(good)
        future[4] = 9
        with self.assertRaisesRegex(ValueError, "version 9"):
            dotnet.store_entries(bytes(future), {})
        for cut in (10, 30, 60, len(good) - 1):
            with self.subTest(cut=cut):
                self.assertRaises(ValueError, dotnet.store_entries,
                                  good[:cut], {})

    def test_forged_entry_count_is_refused_at_once(self):
        for version in (1, 2, 3):
            store = bytearray(make_assembly_store([("App.dll", b"MZ")],
                                                  version))
            struct.pack_into("<I", store, 8, 0xFFFFFFFF)
            with self.subTest(version=version), \
                    self.assertRaisesRegex(ValueError, "truncated"):
                dotnet.store_entries(bytes(store), {})

    def test_payload_section(self):
        for wide in (True, False):
            with self.subTest(wide=wide):
                self.assertEqual(
                    dotnet.payload(make_payload_so(b"XABA data", wide)),
                    b"XABA data")
        self.assertIsNone(dotnet.payload(b"\x7fELF" + b"\0" * 8))
        self.assertIsNone(dotnet.payload(b"MZ"))

    def test_native_windows_dll_is_told_apart(self):
        pe = bytearray(make_assembly("App.dll", [KEY]))
        struct.pack_into("<2I", pe, 0x40 + 24 + 96 + 14 * 8, 0, 0)
        self.assertRaises(cil.NotDotNet, cil.Assembly, bytes(pe))

    def test_damaged_files_only_raise_value_error(self):
        rng = random.Random(7)
        pe = make_assembly("App.dll", [KEY, "x" * 200])
        store = make_assembly_store([("App.dll", pe)], 3)

        def everything(blob):
            asm = cil.Assembly(blob)
            asm.strings()
            asm.resources()
            cil.accept_all_checks(asm)

        for blob, read in ((pe, everything), (_data("CertChecks.dll"), everything),
                           (store, lambda b: dotnet.store_entries(b, {})),
                           (_lz4(pe), dotnet.decompress),
                           (make_payload_so(store), dotnet.payload)):
            for _ in range(400):
                bad = bytearray(blob)
                for _i in range(rng.randint(1, 6)):
                    bad[rng.randrange(min(len(bad), 6000))] = rng.randrange(256)
                try:
                    read(bytes(bad[:rng.randint(1, len(bad))]))
                    read(bytes(bad))
                except ValueError:
                    pass

    def test_framework_names(self):
        for name in ("System.Private.CoreLib.dll", "mscorlib.dll",
                     "Xamarin.Forms.Core", "Microsoft.Maui.dll",
                     "_Microsoft.Android.Resource.Designer.dll",
                     "UnityEngine.CoreModule.dll", "assemblies/System.dll",
                     "lib/arm64-v8a/lib_System.Net.Http.dll.so"):
            self.assertTrue(dotnet.is_framework(name), name)
        for name in ("BankApp.dll", "Systematic.dll", "Monolith.Core.dll",
                     "Assembly-CSharp.dll", "Newtonsoft.Json.dll", "",
                     "lib/arm64-v8a/lib_BankApp.dll.so"):
            self.assertFalse(dotnet.is_framework(name), name)


class TestScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="masa_dotnet_")
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        with contextlib.redirect_stdout(io.StringIO()):
            cls.apk, cls.ipa = build_apk(cls.tmp), build_ipa(cls.tmp)
        cls.app = make_assembly("BankApp.dll", [KEY, "Login failed"])
        cls.bcl = make_assembly("System.Net.Http.dll", [KEY])

    def _scan(self, entries, base=None, analyze=analyze_apk):
        """The result, and the (file, rule) findings inside `entries`."""
        base = base or self.apk
        path = os.path.join(self.tmp, "app" + os.path.splitext(base)[1])
        shutil.copy(base, path)
        with zipfile.ZipFile(path, "a") as zf:
            for name, data in entries.items():
                zf.writestr(name, data)
        kwargs = {"use_decompiler": False} if analyze is analyze_apk else {}
        with contextlib.redirect_stdout(io.StringIO()):
            result = analyze(path, **kwargs)
        return result, [(f.file, f.rule.id) for f in result.findings
                        if (f.file or "").startswith(tuple(entries))]

    def test_every_packaging(self):
        pairs = [("System.Net.Http.dll", _lz4(self.bcl)),
                 ("BankApp.dll", _lz4(self.app))]
        blob = "assemblies/assemblies.blob"
        so = "lib/arm64-v8a/libassemblies.arm64-v8a.blob.so"
        new = "lib/arm64-v8a/libassembly-store.so"
        one = "lib/arm64-v8a/lib_BankApp.dll.so"
        cases = {
            "plain": ({"assemblies/BankApp.dll": self.app,
                       "assemblies/System.Net.Http.dll": self.bcl},
                      "assemblies/BankApp.dll"),
            "compressed": ({"assemblies/BankApp.dll": _lz4(self.app)},
                           "assemblies/BankApp.dll"),
            "store 1": ({blob: make_assembly_store(pairs, 1),
                         "assemblies/assemblies.manifest":
                             make_store_manifest([n for n, _d in pairs])},
                        blob + "/BankApp.dll"),
            "store 1, no manifest": ({blob: make_assembly_store(pairs, 1)},
                                     blob + "/BankApp.dll"),
            "store 2": ({so: make_payload_so(make_assembly_store(pairs, 2))},
                        so + "/BankApp.dll"),
            "store 3": ({new: make_payload_so(make_assembly_store(pairs, 3))},
                        new + "/BankApp.dll"),
            "one per library": ({one: make_payload_so(_lz4(self.app))}, one),
            "Unity": ({"assets/bin/Data/Managed/Assembly-CSharp.dll":
                       make_assembly("Assembly-CSharp.dll", [KEY])},
                      "assets/bin/Data/Managed/Assembly-CSharp.dll"),
        }
        for label, (entries, where) in cases.items():
            with self.subTest(label):
                result, found = self._scan(entries)
                # the key once, in the app's assembly: none from System.*,
                # and no C hardening finding on a library that has no code
                self.assertEqual(found, [(where, "SEC-001")])
                self.assertTrue(result.coverage.complete)
                self.assertEqual(result.coverage.degraded, [])

    def test_weak_crypto_end_to_end(self):
        name = "assemblies/CryptoChecks.dll"
        result, found = self._scan({name: _lz4(_data("CryptoChecks.dll"))})
        self.assertEqual(sorted(r for f, r in found if f == name),
                         ["CRY-001", "CRY-001", "CRY-002", "CRY-002",
                          "CRY-005"])
        texts = {f.snippet for f in result.findings if f.file == name}
        self.assertIn("BankApp.Crypto.BadDes: DES.Create", texts)

    def test_preference_secrets_end_to_end(self):
        name = "assemblies/PrefChecks.dll"
        _result, found = self._scan({name: _lz4(_data("PrefChecks.dll"))})
        self.assertEqual([r for f, r in found if f == name], ["STO-001"] * 2)

    def test_code_and_embedded_files_end_to_end(self):
        name = "assemblies/CertChecks.dll"
        result, found = self._scan({name: _lz4(_data("CertChecks.dll")),
                                    "assemblies/x86/CertChecks.dll":
                                        _data("CertChecksDebug.dll")})
        config = name + "/BankApp.appsettings.json"
        self.assertEqual([r for f, r in found if f == name], ["NET-004"] * 8)
        self.assertEqual(sorted(r for f, r in found if f == config),
                         ["NET-001", "NET-010", "SEC-001"])
        self.assertTrue(result.coverage.complete)
        self.assertEqual(result.coverage.degraded, [])
        code = [f for f in result.findings if f.rule.id == "NET-004" and
                f.file == name][0]
        self.assertEqual(code.extra["method"],
                         "BankApp.Checks.BadGlobalLambda")

    def test_code_no_c_compiler_made(self):
        aot = "lib/arm64-v8a/libaot-BankApp.dll.so"
        tables = "lib/arm64-v8a/libxamarin-app.so"
        other = "lib/arm64-v8a/libbank.so"
        _result, found = self._scan({
            aot: make_elf64(b"\0" * 64, exports=["mono_aot_file_info"]),
            tables: make_elf64(b"\0" * 64, imports=["abort"], exports=[
                "application_config", "mono_aot_mode_name"]),
            other: make_elf64(b"\0" * 64, exports=["application_config"])})
        rules = {n: {r for f, r in found if f == n}
                 for n in (aot, tables, other)}
        for name in (aot, tables):
            self.assertFalse({"NAT-007", "NAT-009"} & rules[name], name)
        self.assertIn("NAT-009", rules[other])

    def test_runtime_library_strings(self):
        url = b"\0http://api.insecure-bank.com/v1/login\0"
        runtime = "lib/arm64-v8a/libSystem.IO.Compression.Native.so"
        own = "lib/arm64-v8a/libmonopoly.so"
        entries = {runtime: make_elf64(url), own: make_elf64(url)}
        _result, found = self._scan(entries)        # no .NET: any library
        self.assertIn((runtime, "NET-001"), found)
        entries["lib/arm64-v8a/libmonodroid.so"] = make_elf64(url)
        _result, found = self._scan(entries)
        self.assertEqual({f for f, r in found if r == "NET-001"}, {own})
        # its hardening is still checked
        self.assertIn((runtime, "NAT-009"), found)

    def test_unreadable_code_is_noted(self):
        pe = bytearray(_data("CertChecks.dll"))
        at = bytes(pe).index(cil.Assembly(bytes(pe)).streams["#~"])
        struct.pack_into("<I", pe, at + 24, 0xFFFFFFFF)
        result, _found = self._scan({"assemblies/CertChecks.dll": bytes(pe)})
        self.assertIn("string literals only",
                      result.coverage.degraded[-1]["detail"])

    def test_ios_assembly(self):
        name = "Payload/VulnBank.app/BankApp.dll"
        _result, found = self._scan({name: self.app}, self.ipa, analyze_ipa)
        self.assertEqual(found, [(name, "SEC-001")])

    def test_other_abis_add_only_what_differs(self):
        name = "lib/%s/libassemblies.%s.blob.so"
        arm = make_assembly("BankApp.dll", [
            KEY, "http://arm-only.insecure-bank.com/v1"])
        entries = {
            name % (abi, abi): make_payload_so(
                make_assembly_store([("BankApp.dll", _lz4(image))], 2))
            for abi, image in (("arm64-v8a", self.app), ("x86_64", self.app),
                               ("armeabi-v7a", arm))}
        _result, found = self._scan(entries)
        # the shared key once; the URL only one ABI has, by its two rules
        self.assertEqual(sorted(r for _f, r in found),
                         ["NET-001", "NET-010", "SEC-001"])

    def test_unreadable_assembly_makes_the_scan_incomplete(self):
        name = "assemblies/BankApp.dll"
        result, _found = self._scan({name: _lz4(self.app)[:-9]})
        self.assertFalse(result.coverage.complete)
        self.assertEqual([(s["file"], s["detail"])
                          for s in result.coverage.skipped],
                         [(name, "corrupt LZ4 data")])

    def test_unknown_store_falls_back_to_raw_strings(self):
        store = bytearray(make_assembly_store([("BankApp.dll", self.app)], 3))
        store[4] = 9
        name = "lib/arm64-v8a/libassembly-store.so"
        result, found = self._scan({name: make_payload_so(bytes(store))})
        self.assertEqual(found, [(name, "SEC-001")])
        self.assertIn("version 9", result.coverage.degraded[-1]["detail"])

    def test_zstandard(self):
        name = "assemblies/BankApp.dll"
        packed = zstd.compress(self.app) if zstd else b"\x28\xb5\x2f\xfd"
        result, found = self._scan({name: struct.pack(
            "<4s2I", b"XAZS", 0, len(self.app)) + packed})
        if zstd:
            self.assertEqual(found, [(name, "SEC-001")])
        else:                       # said out loud, never a clean result
            self.assertFalse(result.coverage.complete)
            self.assertIn("Python 3.14", result.coverage.skipped[0]["detail"])

    def test_native_windows_dll_is_ignored(self):
        pe = bytearray(self.app)
        struct.pack_into("<2I", pe, 0x40 + 24 + 96 + 14 * 8, 0, 0)
        result, found = self._scan({"assets/tool.dll": bytes(pe)})
        self.assertEqual(found, [])
        self.assertTrue(result.coverage.complete)

    def test_framework_is_named(self):
        for name in ("assemblies/assemblies.blob",
                     "assemblies/assemblies.arm64_v8a.blob",
                     "lib/arm64-v8a/libassemblies.arm64-v8a.blob.so",
                     "lib/arm64-v8a/libassembly-store.so"):
            with self.subTest(name):
                from masa.framework import detect
                self.assertEqual([f["name"] for f in detect([name])],
                                 ["Xamarin/.NET"])


if __name__ == "__main__":
    unittest.main()
