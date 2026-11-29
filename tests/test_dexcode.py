"""Bytecode checks (masa.dexcode) on dex files assembled by samples.DexAsm.

Each check gets a vulnerable method that must fire and a safe twin that must
not, written the way javac/D8 emit them."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from masa import dexcode  # noqa: E402
from masa.rules import BY_ID  # noqa: E402
from masa.samples import DexAsm  # noqa: E402

A = "Lcom/demo/A;"
STR = "Ljava/lang/String;"
SB = "Ljava/lang/StringBuilder;"
GET_BYTES = (STR, "getBytes", "L", "[B")
KEY_INIT = ("Ljavax/crypto/spec/SecretKeySpec;", "<init>", "VLL", "V")
IV_INIT = ("Ljavax/crypto/spec/IvParameterSpec;", "<init>", "VL", "V")
NEXT_BYTES = ("Ljava/security/SecureRandom;", "nextBytes", "VL", "V")
LOG_D = ("Landroid/util/Log;", "d", "ILL", "I")
SB_INIT = (SB, "<init>", "V", "V")
SB_APPEND = (SB, "append", "LL", SB)
SB_STR = (SB, "toString", "L", STR)
JS = ("Landroid/webkit/WebSettings;", "setJavaScriptEnabled", "VZ", "V")
PUT = ("Landroid/content/SharedPreferences$Editor;", "putString", "LLL",
       "Landroid/content/SharedPreferences$Editor;")
DB = ("Lcom/demo/Helper;", "getWritableDatabase", "L",
      "Landroid/database/sqlite/SQLiteDatabase;")
KEY_FIELD = (A, "key", STR)
IV_FIELD = (A, "IV", "[B")
PW_FIELD = (A, "password", STR)
TYPE_FIELD = (A, "inputType", STR)


def scan(asm):
    return [(f.rule.id, f.match) for f in
            dexcode.analyze(asm.build(), "classes.dex", BY_ID)]


def rules(asm):
    return sorted(r for r, _m in scan(asm))


class CryptoTest(unittest.TestCase):
    def test_key_from_field_through_helper(self):
        # class A { String key = "super secret"; byte[] enc(byte[] k) {
        #   new SecretKeySpec(k, "AES"); } void run() { enc(key.getBytes()); } }
        asm = DexAsm()
        asm.method(A, "<init>", "V", 2, [
            ("const-string", 0, "This is the super secret key 123"),
            ("iput", 0, 1, KEY_FIELD), ("return-void",)])
        asm.method(A, "enc", "VL", 4, [
            ("new-instance", 0, "Ljavax/crypto/spec/SecretKeySpec;"),
            ("const-string", 1, "AES"),
            ("invoke", "direct", KEY_INIT, [0, 3, 1]), ("return-void",)])
        asm.method(A, "run", "V", 3, [
            ("iget", 0, 2, KEY_FIELD),
            ("invoke", "virtual", GET_BYTES, [0]), ("move-result", 0),
            ("invoke", "virtual", (A, "enc", "VL", "V"), [2, 0]),
            ("return-void",)])
        found = scan(asm)
        self.assertEqual([r for r, _m in found], ["CRY-008"])
        self.assertIn('"This is the super secret key 123"', found[0][1])
        self.assertIn("enc(", found[0][1])

    def test_key_from_parameter_alone_is_quiet(self):
        asm = DexAsm()
        asm.method(A, "enc", "VL", 4, [
            ("new-instance", 0, "Ljavax/crypto/spec/SecretKeySpec;"),
            ("const-string", 1, "AES"),
            ("invoke", "direct", KEY_INIT, [0, 3, 1]), ("return-void",)])
        self.assertEqual(rules(asm), [])

    def test_zero_iv_fires_random_iv_does_not(self):
        asm = DexAsm()
        asm.method(A, "zero", "V", 3, [
            ("const4", 0, 16), ("new-array", 1, 0, "[B"),
            ("new-instance", 2, "Ljavax/crypto/spec/IvParameterSpec;"),
            ("invoke", "direct", IV_INIT, [2, 1]), ("return-void",)])
        self.assertEqual(rules(asm), ["CRY-006"])
        safe = DexAsm()
        safe.method(A, "random", "V", 4, [
            ("const4", 0, 16), ("new-array", 1, 0, "[B"),
            ("new-instance", 3, "Ljava/security/SecureRandom;"),
            ("invoke", "virtual", NEXT_BYTES, [3, 1]),
            ("new-instance", 2, "Ljavax/crypto/spec/IvParameterSpec;"),
            ("invoke", "direct", IV_INIT, [2, 1]), ("return-void",)])
        self.assertEqual(rules(safe), [])

    def test_static_iv_from_clinit(self):
        # static final byte[] IV = {1, 2, ...}; new IvParameterSpec(IV)
        asm = DexAsm()
        asm.method(A, "<clinit>", "V", 2, [
            ("const4", 0, 4), ("new-array", 1, 0, "[B"),
            ("fill", 1, b"\x01\x02\x03\x04"), ("sput", 1, IV_FIELD),
            ("return-void",)], static=True)
        asm.method(A, "use", "V", 2, [
            ("sget", 0, IV_FIELD),
            ("new-instance", 1, "Ljavax/crypto/spec/IvParameterSpec;"),
            ("invoke", "direct", IV_INIT, [1, 0]), ("return-void",)],
            static=True)
        found = scan(asm)
        self.assertEqual([r for r, _m in found], ["CRY-006"])
        self.assertIn("field A.IV = constant byte[]", found[0][1])


class LogStorageTest(unittest.TestCase):
    def _log(self, field):
        # Log.d("tag", "login " + this.<field>)
        asm = DexAsm()
        asm.method(A, "login", "V", 4, [
            ("new-instance", 0, SB), ("invoke", "direct", SB_INIT, [0]),
            ("const-string", 1, "login password: "),
            ("invoke", "virtual", SB_APPEND, [0, 1]),
            ("iget", 1, 3, field),
            ("invoke", "virtual", SB_APPEND, [0, 1]),
            ("invoke", "virtual", SB_STR, [0]), ("move-result", 1),
            ("const-string", 2, "tag"),
            ("invoke", "static", LOG_D, [2, 1]), ("return-void",)])
        return asm

    def test_password_field_in_log(self):
        found = scan(self._log(PW_FIELD))
        self.assertEqual(found, [("LOG-001", "Log.d(field A.password)")])

    def test_password_label_alone_is_not_a_leak(self):
        self.assertEqual(rules(self._log(TYPE_FIELD)), [])

    def test_secret_pref_key(self):
        asm = DexAsm()
        asm.method(A, "save", "VL", 4, [
            ("const-string", 0, "user_password"),
            ("const-string", 1, "x"),
            ("invoke", "interface", PUT, [3, 0, 1]), ("return-void",)])
        asm.method(A, "theme", "VL", 4, [
            ("const-string", 0, "theme"), ("const-string", 1, "dark"),
            ("invoke", "interface", PUT, [3, 0, 1]), ("return-void",)])
        self.assertEqual(scan(asm),
                         [("STO-001", 'putString("user_password")')])

    def test_sqlite_once_per_dex(self):
        asm = DexAsm()
        for name in ("a", "b"):
            asm.method(A, name, "VL", 2, [
                ("invoke", "virtual", DB, [1]), ("return-void",)])
        self.assertEqual(rules(asm), ["STO-004"])

    def test_javascript_true_only(self):
        asm = DexAsm()
        asm.method(A, "on", "VL", 2, [
            ("const4", 0, 1), ("invoke", "virtual", JS, [1, 0]),
            ("return-void",)])
        asm.method(A, "off", "VL", 2, [
            ("const4", 0, 0), ("invoke", "virtual", JS, [1, 0]),
            ("return-void",)])
        self.assertEqual(rules(asm), ["NET-018"])


INTENT = "Landroid/content/Intent;"
GET_INTENT = (A, "getIntent", "L", INTENT)
NESTED = (INTENT, "getParcelableExtra", "LL", "Landroid/os/Parcelable;")
EXTRA = (INTENT, "getStringExtra", "LL", STR)
GET_DATA = (INTENT, "getData", "L", "Landroid/net/Uri;")
URI_STR = ("Landroid/net/Uri;", "toString", "L", STR)
START = (A, "startActivity", "VL", "V")
RAW = ("Landroid/database/sqlite/SQLiteDatabase;", "rawQuery", "LLL",
       "Landroid/database/Cursor;")
LOAD = ("Landroid/webkit/WebView;", "loadUrl", "VL", "V")
FILE_INIT = ("Ljava/io/File;", "<init>", "VL", "V")


def redirect(getter):
    # startActivity((Intent) getIntent().getXxxExtra("next"))
    asm = DexAsm()
    asm.method(A, "onCreate", "V", 4, [
        ("invoke", "virtual", GET_INTENT, [3]), ("move-result", 0),
        ("const-string", 1, "next"),
        ("invoke", "virtual", getter, [0, 1]), ("move-result", 2),
        ("invoke", "virtual", START, [3, 2]), ("return-void",)])
    return asm


class TaintTest(unittest.TestCase):
    def test_intent_redirection(self):
        found = scan(redirect(NESTED))
        self.assertEqual([r for r, _m in found], ["IPC-001"])
        self.assertIn('getParcelableExtra("next")', found[0][1])

    def test_string_extra_is_not_an_intent(self):
        self.assertEqual(rules(redirect(EXTRA)), [])

    def test_only_exported_components_count(self):
        data = redirect(NESTED).build()
        self.assertEqual(dexcode.analyze(data, "c.dex", BY_ID, set()), [])
        self.assertEqual(len(dexcode.analyze(data, "c.dex", BY_ID, {A})), 1)

    def test_sql_injection_through_helper(self):
        # onReceive(ctx, i) { find(i.getStringExtra("id")); }
        # find(String id) { db.rawQuery("SELECT * FROM t WHERE id=" + id) }
        asm = DexAsm()
        asm.method(A, "onReceive", "VLL", 5, [
            ("const-string", 0, "id"),
            ("invoke", "virtual", EXTRA, [4, 0]), ("move-result", 1),
            ("invoke", "virtual", (A, "find", "VL", "V"), [2, 1]),
            ("return-void",)])
        asm.method(A, "find", "VL", 5, [
            ("new-instance", 0, SB), ("invoke", "direct", SB_INIT, [0]),
            ("const-string", 1, "SELECT * FROM t WHERE id="),
            ("invoke", "virtual", SB_APPEND, [0, 1]),
            ("invoke", "virtual", SB_APPEND, [0, 4]),
            ("invoke", "virtual", SB_STR, [0]), ("move-result", 1),
            ("sget", 2, (A, "db", "Landroid/database/sqlite/SQLiteDatabase;")),
            ("invoke", "virtual", RAW, [2, 1, 0]), ("return-void",)])
        found = scan(asm)
        self.assertEqual([r for r, _m in found], ["INP-001"])
        self.assertIn('onReceive intent.getStringExtra("id")', found[0][1])
        self.assertIn("-> rawQuery(parameter 1)", found[0][1])

    def test_constant_sql_is_quiet(self):
        asm = DexAsm()
        asm.method(A, "onCreate", "V", 4, [
            ("const-string", 1, "SELECT 1"),
            ("sget", 2, (A, "db", "Landroid/database/sqlite/SQLiteDatabase;")),
            ("invoke", "virtual", RAW, [2, 1, 0]), ("return-void",)])
        self.assertEqual(rules(asm), [])

    def test_deep_link_into_webview(self):
        asm = DexAsm()
        asm.method(A, "onCreate", "V", 4, [
            ("invoke", "virtual", GET_INTENT, [3]), ("move-result", 0),
            ("invoke", "virtual", GET_DATA, [0]), ("move-result", 0),
            ("invoke", "virtual", URI_STR, [0]), ("move-result", 0),
            ("sget", 1, (A, "web", "Landroid/webkit/WebView;")),
            ("invoke", "virtual", LOAD, [1, 0]), ("return-void",)])
        self.assertEqual(rules(asm), ["INP-004"])

    def test_file_from_extra(self):
        asm = DexAsm()
        asm.method(A, "onNewIntent", "VL", 4, [
            ("const-string", 0, "path"),
            ("invoke", "virtual", EXTRA, [3, 0]), ("move-result", 1),
            ("new-instance", 2, "Ljava/io/File;"),
            ("invoke", "direct", FILE_INIT, [2, 1]), ("return-void",)])
        self.assertEqual(rules(asm), ["INP-002"])


class ProviderTest(unittest.TestCase):
    QB = ("Landroid/database/sqlite/SQLiteQueryBuilder;", "query",
          "LLLLLLLL", "Landroid/database/Cursor;",
          ("Landroid/database/sqlite/SQLiteDatabase;", "[Ljava/lang/String;",
           STR, "[Ljava/lang/String;", STR, STR, STR))

    def provider(self):
        # query(uri, projection, selection, selectionArgs, sortOrder):
        # qb.query(db, projection=null, selection, selectionArgs, ...)
        asm = DexAsm()
        asm.method(A, "query", "LLLLLL", 10, [
            ("sget", 0, (A, "qb", self.QB[0])),
            ("sget", 1, (A, "db", "Landroid/database/sqlite/SQLiteDatabase;")),
            ("const4", 2, 0),
            ("invoke", "virtual", self.QB, [0, 1, 2, 7, 8]),
            ("return-void",)])
        return asm.build()

    def test_selection_from_exported_provider(self):
        found = dexcode.analyze(self.provider(), "c.dex", BY_ID,
                                {A: "provider"})
        self.assertEqual([(f.rule.id, f.match) for f in found], [
            ("INP-001", "SQLiteQueryBuilder.query(query() argument 3)")])

    def test_activity_named_query_is_not_a_provider(self):
        self.assertEqual(dexcode.analyze(self.provider(), "c.dex", BY_ID,
                                         {A: "activity"}), [])


class SanitizerTest(unittest.TestCase):
    def test_sanitized_path_is_quiet(self):
        clean = (A, "sanitizeInput", "LL", STR)
        asm = DexAsm()
        asm.method(A, "onNewIntent", "VL", 4, [
            ("const-string", 0, "path"),
            ("invoke", "virtual", EXTRA, [3, 0]), ("move-result", 1),
            ("invoke", "static", clean, [1]), ("move-result", 1),
            ("new-instance", 2, "Ljava/io/File;"),
            ("invoke", "direct", FILE_INIT, [2, 1]), ("return-void",)])
        self.assertEqual(rules(asm), [])


class ControlFlowTest(unittest.TestCase):
    def test_value_from_a_block_that_jumps_away_does_not_leak(self):
        # if (p != 0) { v1 = new byte[16]; return; }
        # other: new IvParameterSpec(v1)  <- the zero array cannot reach
        # here; a straight-through pass used to think it did
        asm = DexAsm()
        asm.method(A, "f", "VL", 4, [
            ("if-eqz", 3, "other"),
            ("const4", 0, 16), ("new-array", 1, 0, "[B"), ("goto", "done"),
            ("label", "other"),
            ("new-instance", 2, "Ljavax/crypto/spec/IvParameterSpec;"),
            ("invoke", "direct", IV_INIT, [2, 1]),
            ("label", "done"), ("return-void",)])
        self.assertEqual(rules(asm), [])

    def test_catch_block_sees_values_from_the_try(self):
        # key = "user_password"; try { risky(); } catch (e) {
        #   editor.putString(key, x); }
        asm = DexAsm()
        asm.method(A, "f", "VL", 4, [
            ("const-string", 0, "user_password"), ("const-string", 1, "x"),
            ("label", "try"),
            ("invoke", "static", (A, "risky", "V", "V"), []),
            ("label", "end"), ("return-void",),
            ("label", "catch"),
            ("invoke", "interface", PUT, [3, 0, 1]), ("return-void",)],
            catch=("try", "end", "catch"))
        self.assertEqual(rules(asm), ["STO-001"])

    def test_either_branch_constant_is_reported(self):
        # iv = p != null ? p : new byte[16]; new IvParameterSpec(iv)
        asm = DexAsm()
        asm.method(A, "f", "VL", 4, [
            ("if-eqz", 3, "zero"),
            ("invoke", "static", (A, "copy", "LL", "[B"), [3]),
            ("move-result", 1), ("goto", "use"),
            ("label", "zero"),
            ("const4", 0, 16), ("new-array", 1, 0, "[B"),
            ("label", "use"),
            ("new-instance", 2, "Ljavax/crypto/spec/IvParameterSpec;"),
            ("invoke", "direct", IV_INIT, [2, 1]), ("return-void",)])
        found = scan(asm)
        self.assertEqual([r for r, _m in found], ["CRY-006"])
        self.assertIn("all-zero byte[]", found[0][1])


class RobustnessTest(unittest.TestCase):
    def test_not_a_dex(self):
        with self.assertRaises(ValueError):
            dexcode.analyze(b"PK\x03\x04" + b"\x00" * 200, "x.dex", BY_ID)

    def test_no_sinks_no_work(self):
        asm = DexAsm()
        asm.method(A, "nop", "V", 1, [("return-void",)])
        self.assertEqual(scan(asm), [])


if __name__ == "__main__":
    unittest.main()
