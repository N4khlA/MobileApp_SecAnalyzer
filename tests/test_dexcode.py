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

    def test_deep_link_sets_the_server_address(self):
        # void saveUrl(String u) { editor.putString("login_url", u); }
        # onCreate: saveUrl(getIntent().getStringExtra("url"))
        def app(key, value):
            asm = DexAsm()
            asm.method(A, "saveUrl", "VL", 4, [
                ("sget", 0, (A, "ed", PUT[0])), ("const-string", 1, key),
                ("invoke", "interface", PUT, [0, 1, 3]), ("return-void",)])
            asm.method(A, "onCreate", "V", 4, value + [
                ("invoke", "virtual", (A, "saveUrl", "VL", "V"), [3, 0]),
                ("return-void",)])
            return asm
        extra = [("invoke", "virtual", GET_INTENT, [3]), ("move-result", 0),
                 ("const-string", 1, "url"),
                 ("invoke", "virtual", EXTRA, [0, 1]), ("move-result", 0)]
        for key in ("login_url", "serverUrl", "api_host", "base_uri"):
            with self.subTest(key):
                self.assertEqual(rules(app(key, extra)), ["INP-007"])
        for key in ("last_curl", "ghost", "title", "server_name"):
            with self.subTest(key):
                self.assertEqual(rules(app(key, extra)), [])
        fixed = [("const-string", 0, "https://demo.com/")]
        self.assertEqual(rules(app("login_url", fixed)), [])

    def test_a_helper_with_a_near_and_a_deeper_sink(self):
        # handle(s) { web.loadUrl(s); find(s); }  find(s) { rawQuery(s) }
        # the summary for loadUrl must not hide the one for rawQuery
        asm = DexAsm()
        asm.method(A, "find", "VL", 4, [
            ("sget", 0, (A, "db", RAW[0])), ("const4", 1, 0),
            ("invoke", "virtual", RAW, [0, 3, 1]), ("return-void",)])
        asm.method(A, "handle", "VL", 4, [
            ("sget", 0, (A, "web", "Landroid/webkit/WebView;")),
            ("invoke", "virtual", LOAD, [0, 3]),
            ("invoke", "virtual", (A, "find", "VL", "V"), [2, 3]),
            ("return-void",)])
        asm.method(A, "onCreate", "V", 4, [
            ("invoke", "virtual", GET_INTENT, [3]), ("move-result", 0),
            ("const-string", 1, "q"),
            ("invoke", "virtual", EXTRA, [0, 1]), ("move-result", 0),
            ("invoke", "virtual", (A, "handle", "VL", "V"), [3, 0]),
            ("return-void",)])
        self.assertEqual(rules(asm), ["INP-001", "INP-004"])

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


RESOLVER = "Landroid/content/ContentResolver;"
OPEN_IN = (RESOLVER, "openInputStream", "LL", "Ljava/io/InputStream;")
GET_DATA = ("Landroid/content/Intent;", "getData", "L", "Landroid/net/Uri;")
EXT_CACHE = ("Landroid/content/Context;", "getExternalCacheDir", "L",
             "Ljava/io/File;")
INT_CACHE = ("Landroid/content/Context;", "getCacheDir", "L", "Ljava/io/File;")
SCHEME = ("Landroid/net/Uri;", "getScheme", "L", STR)
PICK, GET = "android.intent.action.PICK", "android.intent.action.GET_CONTENT"
OPEN_DOC = "android.intent.action.OPEN_DOCUMENT"
CONTRACT = "Landroidx/activity/result/contract/ActivityResultContracts$"


class PickedFileTest(unittest.TestCase):
    """INP-008: a file another app returned, copied to shared storage."""

    def app(self, action=PICK, folder=EXT_CACHE, extra=(), asker="Lcom/demo/A$1;",
            contract=None):
        asm = DexAsm()
        asm.method(asker, "onClick", "VL", 3, [
            ("new-instance", 0, CONTRACT + contract) if contract else
            ("const-string", 0, action), ("return-void",)])
        # copy(context, uri): File f = context.getExternalCacheDir(); ...
        copy = ("Lcom/demo/Files;", "copy", "VLL", "V")
        asm.method(copy[0], "copy", "VLL", 5, [
            *call(folder, [3], result=0), *extra,
            *call(OPEN_IN, [2, 4], result=1), ("return-void",)], static=True)
        if contract:         # ActivityResultCallback.onActivityResult(uri)
            asm.method(A, "onActivityResult", "VL", 2, [
                *call(copy, [0, 1], "static"), ("return-void",)])
        else:
            asm.method(A, "onActivityResult", "VIIL", 5, [
                *call(GET_DATA, [4], result=0),
                *call(copy, [1, 0], "static"), ("return-void",)])
        return asm

    def test_picked_file_copied_to_shared_storage(self):
        for action in (PICK, GET):
            with self.subTest(action=action):
                self.assertEqual(rules(self.app(action)), ["INP-008"])

    def test_through_the_activity_result_api(self):
        self.assertEqual(rules(self.app(contract="GetContent;")), ["INP-008"])
        self.assertEqual(rules(self.app(contract="OpenDocument;")), [])

    def test_the_system_picker_cannot_be_replaced(self):
        self.assertEqual(rules(self.app(OPEN_DOC)), [])

    def test_another_class_asks(self):
        self.assertEqual(rules(self.app(asker="Lcom/demo/Other;")), [])

    def test_copied_to_private_storage(self):
        self.assertEqual(rules(self.app(folder=INT_CACHE)), [])

    def test_uri_checked_first(self):
        self.assertEqual(rules(self.app(
            extra=call(SCHEME, [4], result=1))), [])

    def test_the_apps_own_uri(self):
        # the same helper, called for a file the app chose itself
        asm = DexAsm()
        asm.method(A, "ask", "V", 2, [("const-string", 0, PICK),
                                      ("return-void",)])
        asm.method(A, "backup", "VL", 5, [
            *call(EXT_CACHE, [3], result=0), *call(OPEN_IN, [2, 4], result=1),
            ("return-void",)])
        self.assertEqual(rules(asm), [])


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


WS = "Landroid/webkit/WebSettings;"
CLIP = "Landroid/content/ClipData;"
FILTER = "Landroid/content/IntentFilter;"
EDIT_TEXT = "Landroid/widget/EditText;"
GET_TEXT = (EDIT_TEXT, "getText", "L", "Landroid/text/Editable;")
OBJ_STR = ("Ljava/lang/Object;", "toString", "L", STR)
LOG_I = ("Landroid/util/Log;", "i", "ILL", "I")


def call(cls_name_shorty_ret, regs, kind="virtual", result=None):
    code = [("invoke", kind, cls_name_shorty_ret, regs)]
    return code + ([("move-result", result)] if result is not None else [])


class FieldFlowTest(unittest.TestCase):
    def test_intent_value_through_a_field_reaches_load_url(self):
        # this.url = getIntent().getStringExtra("url"); web.loadUrl(this.url)
        url = (A, "url", STR)
        asm = DexAsm()
        asm.method(A, "onCreate", "VL", 5, [
            ("invoke", "virtual", GET_INTENT, [3]), ("move-result", 0),
            ("const-string", 1, "url"),
            ("invoke", "virtual", EXTRA, [0, 1]), ("move-result", 2),
            ("iput", 2, 3, url), ("iget", 1, 3, url),
            ("invoke", "virtual", LOAD, [4, 1]), ("return-void",)])
        # a field nothing tainted was written to stays a plain field
        asm.method(A, "onResume", "VL", 3, [
            ("iget", 0, 1, url), ("invoke", "virtual", LOAD, [2, 0]),
            ("return-void",)])
        self.assertEqual(rules(asm), ["INP-004"])


class ForwardedIntentTest(unittest.TestCase):
    """An exported component forwarding attacker data in an explicit Intent
    makes that extra attacker data in the private component it targets."""

    DEEP, WEB, HELP = ("Lcom/demo/app/Deep;", "Lcom/demo/app/Web;",
                       "Lcom/demo/app/Help;")
    PUT = (INTENT, "putExtra", "LLL", INTENT)
    INIT = (INTENT, "<init>", "VLL", "V")

    def forward(self, target, key, value_from_intent=True):
        """onCreate: new Intent(this, target).putExtra(key, value);
        startActivity(it). value: getIntent().getStringExtra("q") or a
        constant."""
        value = ([("invoke", "virtual", GET_INTENT, [6]), ("move-result", 0),
                  ("const-string", 1, "q"),
                  ("invoke", "virtual", EXTRA, [0, 1]), ("move-result", 0)]
                 if value_from_intent else [("const-string", 0, "help.html")])
        return value + [
            ("new-instance", 2, INTENT), ("const-class", 3, target),
            ("invoke", "direct", self.INIT, [2, 6, 3]),
            ("const-string", 4, key),
            ("invoke", "virtual", self.PUT, [2, 4, 0]),
            ("invoke", "virtual", START, [6, 2])]

    def load(self, cls, key):
        get = (cls, "getIntent", "L", INTENT)
        return [("invoke", "virtual", get, [3]), ("move-result", 0),
                ("const-string", 1, key),
                ("invoke", "virtual", EXTRA, [0, 1]), ("move-result", 0),
                ("invoke", "virtual", LOAD, [2, 0]), ("return-void",)]

    def scan(self, asm):
        return sorted((f.rule.id, f.snippet.split(":")[0]) for f in
                      dexcode.analyze(asm.build(), "classes.dex", BY_ID,
                                      exported={self.DEEP: "activity"},
                                      app_package="com.demo.app"))

    def test_forwarded_extra_reaches_private_webview(self):
        asm = DexAsm()
        asm.method(self.DEEP, "onCreate", "VL", 7,
                   self.forward(self.WEB, "url") +
                   self.forward(self.HELP, "page", value_from_intent=False) +
                   [("return-void",)])
        asm.method(self.WEB, "onCreate", "VL", 4, self.load(self.WEB, "url"))
        # a key nobody forwarded, and a target that only gets a constant
        asm.method(self.WEB, "onResume", "VL", 4,
                   self.load(self.WEB, "title"))
        asm.method(self.HELP, "onCreate", "VL", 4,
                   self.load(self.HELP, "page"))
        self.assertEqual(self.scan(asm),
                         [("INP-004", "com.demo.app.Web.onCreate")])

    def test_extra_put_into_another_intent_is_not_forwarded(self):
        """new Intent(this, Web.class), then a separate new Intent() gets
        the extra: Web is not sent it."""
        asm = DexAsm()
        asm.method(self.DEEP, "onCreate", "VL", 7, [
            ("new-instance", 2, INTENT), ("const-class", 3, self.WEB),
            ("invoke", "direct", self.INIT, [2, 6, 3]),
            ("invoke", "virtual", START, [6, 2]),
            ("invoke", "virtual", GET_INTENT, [6]), ("move-result", 0),
            ("const-string", 1, "q"),
            ("invoke", "virtual", EXTRA, [0, 1]), ("move-result", 0),
            ("new-instance", 2, INTENT),
            ("invoke", "direct", (INTENT, "<init>", "V", "V"), [2]),
            ("const-string", 4, "url"),
            ("invoke", "virtual", self.PUT, [2, 4, 0]),
            ("return-void",)])
        asm.method(self.WEB, "onCreate", "VL", 4, self.load(self.WEB, "url"))
        self.assertEqual(self.scan(asm), [])

    def test_private_component_alone_stays_quiet(self):
        asm = DexAsm()
        asm.method(self.WEB, "onCreate", "VL", 4, self.load(self.WEB, "url"))
        self.assertEqual(self.scan(asm), [])


class LoggedObjectTest(unittest.TestCase):
    """Logging an object whose toString() reads its password field logs the
    password (OVAA: Log.d("ovaa", "Processing " + new LoginData(e, p)))."""

    def data_class(self, asm, cls, fields):
        """cls with String fields, a constructor, and a toString that reads
        every field into a StringBuilder."""
        body = [("new-instance", 0, SB), ("invoke", "direct", SB_INIT, [0])]
        for f in fields:
            body += [("iget", 1, 2, (cls, f, STR)),
                     ("invoke", "virtual", SB_APPEND, [0, 1])]
        asm.method(cls, "toString", "L", 3, body + [
            ("invoke", "virtual", SB_STR, [0]), ("move-result", 0),
            ("return-object", 0)])

    def log_new(self, cls):
        """processLogin(a, b): Log.d("ovaa", "Processing " + new cls(a, b))"""
        init = (cls, "<init>", "VLL", "V")
        return [("new-instance", 0, cls),
                ("invoke", "direct", init, [0, 5, 6]),
                ("new-instance", 1, SB), ("invoke", "direct", SB_INIT, [1]),
                ("const-string", 2, "Processing "),
                ("invoke", "virtual", SB_APPEND, [1, 2]),
                ("invoke", "virtual", SB_APPEND, [1, 0]),
                ("invoke", "virtual", SB_STR, [1]), ("move-result", 1),
                ("const-string", 2, "ovaa"),
                ("invoke", "static", LOG_D, [2, 1]), ("return-void",)]

    def test_object_with_password_in_tostring(self):
        login = "Lcom/demo/app/LoginData;"
        asm = DexAsm()
        self.data_class(asm, login, ["email", "password"])
        asm.method(A, "processLogin", "VLL", 7, self.log_new(login))
        self.assertEqual(rules(asm), ["LOG-001"])

    def test_getter_on_object_logs_only_the_getter(self):
        """Log.d("ovaa", new LoginData(a, b).getEmail()): the email, not
        the object."""
        login = "Lcom/demo/app/LoginData;"
        asm = DexAsm()
        self.data_class(asm, login, ["email", "password"])
        init = (login, "<init>", "VLL", "V")
        asm.method(A, "processLogin", "VLL", 7, [
            ("new-instance", 0, login),
            ("invoke", "direct", init, [0, 5, 6]),
            ("invoke", "virtual", (login, "getEmail", "L", STR), [0]),
            ("move-result", 1), ("const-string", 2, "ovaa"),
            ("invoke", "static", LOG_D, [2, 1]), ("return-void",)])
        self.assertEqual(rules(asm), [])

    def test_push_token_in_tostring_is_not_a_credential(self):
        """LOG-001 leaves push and session tokens alone."""
        device = "Lcom/demo/app/Device;"
        asm = DexAsm()
        self.data_class(asm, device, ["name", "token"])
        asm.method(A, "register", "VLL", 7, self.log_new(device))
        self.assertEqual(rules(asm), [])

    def test_boolean_flag_named_like_a_secret(self):
        """toString() printing a hasPassword boolean prints no password."""
        form = "Lcom/demo/app/Form;"
        asm = DexAsm()
        asm.method(form, "toString", "L", 3, [
            ("new-instance", 0, SB), ("invoke", "direct", SB_INIT, [0]),
            ("iget-boolean", 1, 2, (form, "hasPassword", "Z")),
            ("invoke", "virtual", (SB, "append", "LZ", SB), [0, 1]),
            ("invoke", "virtual", SB_STR, [0]), ("move-result", 0),
            ("return-object", 0)])
        asm.method(A, "show", "VLL", 7, self.log_new(form))
        self.assertEqual(rules(asm), [])

    def test_object_without_secret_in_tostring(self):
        profile = "Lcom/demo/app/Profile;"
        asm = DexAsm()
        self.data_class(asm, profile, ["name"])
        asm.method(A, "show", "VLL", 7, self.log_new(profile))
        self.assertEqual(rules(asm), [])


def concat(label, field_reg, out):
    return ([("new-instance", out, SB)] +
            call(SB_INIT, [out], "direct") +
            [("const-string", 0, label)] + call(SB_APPEND, [out, 0]) +
            call(GET_TEXT, [field_reg], result=0) +
            call(OBJ_STR, [0], result=0) + call(SB_APPEND, [out, 0]) +
            call(SB_STR, [out], result=out))


class ApiCallTest(unittest.TestCase):
    """Calls whose literal arguments decide the claim (no decompiler)."""

    def test_webview_file_access_true_only(self):
        asm = DexAsm()
        for name in ("setAllowFileAccess", "setAllowFileAccessFromFileURLs"):
            asm.method(A, name + "On", "VL", 2, [("const4", 0, 1)] +
                       call((WS, name, "VZ", "V"), [1, 0]) + [("return-void",)])
            asm.method(A, name + "Off", "VL", 2, [("const4", 0, 0)] +
                       call((WS, name, "VZ", "V"), [1, 0]) + [("return-void",)])
        self.assertEqual(rules(asm), ["NET-012", "NET-013"])

    def test_ssl_error_proceed(self):
        asm = DexAsm()
        asm.method(A, "onReceivedSslError", "VLLL", 4, call(
            ("Landroid/webkit/SslErrorHandler;", "proceed", "V", "V"), [2]) +
            [("return-void",)])
        asm.method(A, "cancelled", "VL", 2, call(
            ("Landroid/webkit/SslErrorHandler;", "cancel", "V", "V"), [1]) +
            [("return-void",)])
        self.assertEqual(rules(asm), ["NET-004"])

    FLAGS = ("Landroid/content/pm/ApplicationInfo;", "flags", "I")
    PROCEED = ("Landroid/webkit/SslErrorHandler;", "proceed", "V", "V")
    LOG = ("Landroid/util/Log;", "d", "ILL", "I")

    def guarded(self, body, after=()):
        """iget flags; and 2; if-eqz skip; body; skip: after"""
        return ([("iget", 0, 3, self.FLAGS), ("and-lit8", 0, 0, 2),
                 ("if-eqz", 0, "skip")] + body +
                [("label", "skip")] + list(after) + [("return-void",)])

    def test_ssl_error_proceed_in_debug_builds_only(self):
        # Cordova's SystemWebViewClient: proceed() only when
        # (getApplicationInfo().flags & FLAG_DEBUGGABLE) != 0
        asm = DexAsm()
        asm.method(A, "onReceivedSslError", "VLLL", 4,
                   self.guarded(call(self.PROCEED, [2])))
        self.assertEqual(rules(asm), [])
        # a debuggable build takes that branch: report it
        self.assertEqual(
            [f.rule.id for f in dexcode.analyze(
                asm.build(), "classes.dex", BY_ID, debuggable=True)],
            ["NET-004"])

    def test_ssl_error_proceed_guard_with_lit16_mask(self):
        # the same guard compiled as and-int/lit16
        asm = DexAsm()
        asm.method(A, "onReceivedSslError", "VLLL", 4, [
            ("iget", 0, 3, self.FLAGS), ("and-lit16", 0, 0, 2),
            ("if-eqz", 0, "skip")] + call(self.PROCEED, [2]) + [
            ("label", "skip"), ("return-void",)])
        self.assertEqual(rules(asm), [])

    def test_ssl_error_proceed_outside_the_guard(self):
        # the flag test guards only a log line; proceed() always runs
        asm = DexAsm()
        asm.method(A, "onReceivedSslError", "VLLL", 4, self.guarded(
            [("const-string", 1, "t")] + call(self.LOG, [1, 1], "static"),
            after=call(self.PROCEED, [2])))
        # BuildConfig.DEBUG survives only in debug builds, where it runs
        debug = ("Lcom/demo/app/BuildConfig;", "DEBUG", "Z")
        asm.method("Lcom/demo/B;", "onReceivedSslError", "VLLL", 4, [
            ("sget", 0, debug), ("if-eqz", 0, "skip")] +
            call(self.PROCEED, [2]) + [("label", "skip"), ("return-void",)])
        self.assertEqual(rules(asm), ["NET-004", "NET-004"])

    def test_remote_debugging_for_a_dev_flavour_only(self):
        # Standard Notes: if (packageName == "com.standardnotes.dev")
        #   WebView.setWebContentsDebuggingEnabled(true)
        def gated(pkg):
            return [("const-string", 1, pkg)] + call(
                ("Lkotlin/jvm/internal/Intrinsics;", "areEqual", "ZLL", "Z"),
                [0, 1], "static", result=2) + [("if-eqz", 2, "skip"),
                ("const4", 0, 1)] + call(
                ("Landroid/webkit/WebView;", "setWebContentsDebuggingEnabled",
                 "VZ", "V"), [0], "static") + [("label", "skip"),
                                               ("return-void",)]
        for pkg, want in (("com.demo.app.dev", []),       # another build
                          ("com.demo.app", ["CFG-013"])):  # this one
            with self.subTest(pkg):
                asm = DexAsm()
                asm.method("Lcom/demo/app/Main;", "onCreate", "V", 4,
                           gated(pkg))
                self.assertEqual([f.rule.id for f in dexcode.analyze(
                    asm.build(), "classes.dex", BY_ID,
                    app_package="com.demo.app")], want)

    def test_remote_debugging_in_the_apps_own_code(self):
        debug_on = [("const4", 0, 1)] + call(
            ("Landroid/webkit/WebView;", "setWebContentsDebuggingEnabled",
             "VZ", "V"), [0], "static")
        asm = DexAsm()
        asm.method("Lcom/demo/app/Main;", "onCreate", "VL", 2,
                   debug_on + [("return-void",)])
        # Cordova's engine, a library, enables it for debuggable builds
        asm.method("Lorg/apache/cordova/engine/SystemWebViewEngine;",
                   "enableRemoteDebugging", "V", 2,
                   debug_on + [("return-void",)])
        found = [f.rule.id for f in dexcode.analyze(
            asm.build(), "classes.dex", BY_ID, app_package="com.demo.app")]
        self.assertEqual(found, ["CFG-013"])

    def test_md5_in_the_apps_own_code_only(self):
        md5 = ("Ljava/security/MessageDigest;", "getInstance", "LL",
               "Ljava/security/MessageDigest;")
        asm = DexAsm()
        for cls in (A, "Lokio/ByteString;"):
            asm.method(cls, "hash", "V", 1, [("const-string", 0, "MD5")] +
                       call(md5, [0], "static") + [("return-void",)])
        asm.method(A, "safe", "V", 1, [("const-string", 0, "SHA-256")] +
                   call(md5, [0], "static") + [("return-void",)])
        found = [f.rule.id for f in dexcode.analyze(
            asm.build(), "c.dex", BY_ID, app_package="com.demo.app")]
        self.assertEqual(found, ["CRY-002"])

    def test_biometric_without_crypto_object(self):
        bp = "Landroidx/biometric/BiometricPrompt;"
        asm = DexAsm()
        asm.method(A, "gate", "VLL", 3, call((bp, "authenticate", "VL", "V"),
                                             [1, 2]) + [("return-void",)])
        asm.method(A, "bound", "VLLL", 4, call(
            (bp, "authenticate", "VLL", "V"), [1, 2, 3]) + [("return-void",)])
        self.assertEqual(rules(asm), ["ATH-003"])

    def test_framework_biometric_inside_a_library_with_both_overloads(self):
        fw = "Landroid/hardware/biometrics/BiometricPrompt;"
        asm = DexAsm()
        asm.method("Lb/d/a/B;", "show", "VLLLLL", 6, call(
            (fw, "authenticate", "VLLL", "V"), [1, 2, 3, 4]) +
            call((fw, "authenticate", "VLLLL", "V"), [1, 2, 3, 4, 5]) +
            [("return-void",)])
        self.assertEqual(rules(asm), [])

    def test_code_from_another_package_context(self):
        ctx = ("Landroid/content/Context;", "createPackageContext", "LLI",
               "Landroid/content/Context;")
        load = ("Ljava/lang/ClassLoader;", "loadClass", "LL", "Ljava/lang/Class;")
        asm = DexAsm()
        asm.method(A, "plugins", "VLL", 4, [("const4", 0, 3)] +
                   call(ctx, [2, 3, 0], result=1) +
                   [("const-string", 0, "com.plugin.Loader")] +
                   call(load, [1, 0]) + [("return-void",)])
        asm.method(A, "own", "VL", 3, [("const-string", 0, "com.demo.B")] +
                   call(load, [2, 0]) + [("return-void",)])
        self.assertEqual(rules(asm), ["SCP-003"])

    def test_xor_with_a_constant_string(self):
        char_at = (STR, "charAt", "CI", "C")
        asm = DexAsm()
        asm.method(A, "decode", "VLI", 4, [("const-string", 0, "amazing")] +
                   call(char_at, [0, 3], result=1) +
                   call(char_at, [2, 3], result=0) +
                   [("xor", 0, 0, 1), ("return-void",)])
        asm.method(A, "alphabet", "VI", 3, [("const-string", 0, "0123456789")] +
                   call(char_at, [0, 2], result=1) + [("return-void",)])
        self.assertEqual(rules(asm), ["CRY-009"])

    def test_clipboard_label_names_a_secret(self):
        plain = (CLIP, "newPlainText", "LLL", CLIP)
        asm = DexAsm()
        for label in ("CC Card", "share link"):
            asm.method(A, "copy" + label[:2], "VL", 3, [
                ("const-string", 0, label)] + call(plain, [0, 2], "static") +
                [("return-void",)])
        self.assertEqual(rules(asm), ["PRI-004"])

    def test_receiver_for_an_app_action_without_export_flags(self):
        reg = ("Landroid/content/Context;", "registerReceiver", "LLL",
               "Landroid/content/Intent;")
        asm = DexAsm()
        for name, action in (("custom", "com.demo.CUSTOM_INTENT"),
                             ("system", "android.intent.action.SCREEN_OFF")):
            asm.method(A, name, "VLL", 4, [
                ("new-instance", 0, FILTER), ("const-string", 1, action)] +
                call((FILTER, "<init>", "VL", "V"), [0, 1], "direct") +
                call(reg, [2, 3, 0]) + [("return-void",)])
        self.assertEqual(rules(asm), ["IPC-006"])

    def test_literal_credentials_in_a_credentials_method(self):
        put = ("Ljava/util/Map;", "put", "LLL", "Ljava/lang/Object;")
        asm = DexAsm()
        for name in ("getUserCreds", "headers"):
            asm.method(A, name, "VL", 3, [
                ("const-string", 0, "shopuser"), ("const-string", 1, "!ns3csh0p")
            ] + call(put, [2, 0, 1], "interface") + [("return-void",)])
        self.assertEqual(rules(asm), ["SEC-009"])

    def test_typed_password_logged_and_typed_text_in_sql(self):
        raw = ("Landroid/database/sqlite/SQLiteDatabase;", "rawQuery", "LLL",
               "Landroid/database/Cursor;")

        asm = DexAsm()
        asm.method(A, "logPw", "VL", 4, concat(" and Password: ", 3, 1) +
                   [("const-string", 0, "t")] + call(LOG_I, [0, 1], "static") +
                   [("return-void",)])
        asm.method(A, "logName", "VL", 4, concat("Name: ", 3, 1) +
                   [("const-string", 0, "t")] + call(LOG_I, [0, 1], "static") +
                   [("return-void",)])
        asm.method(A, "search", "VLL", 5, concat("SELECT * FROM u WHERE n='", 4, 1) +
                   call(raw, [3, 1, 2]) + [("return-void",)])
        self.assertEqual(rules(asm), ["INP-001", "LOG-001"])


class IntentDataTest(unittest.TestCase):
    """Implicit broadcasts with extras, results built from caller data, and
    world-readable files."""
    INTENT_INIT = (INTENT, "<init>", "VL", "V")
    PUT_EXTRA = (INTENT, "putExtra", "LLL", INTENT)
    SET_PACKAGE = (INTENT, "setPackage", "LL", INTENT)
    SEND = ("Landroid/content/Context;", "sendBroadcast", "VL", "V")

    def broadcast(self, asm, name, action, explicit=False):
        code = [("new-instance", 0, INTENT), ("const-string", 1, action)]
        code += call(self.INTENT_INIT, [0, 1], "direct")
        code += [("const-string", 1, "password")]
        code += call(self.PUT_EXTRA, [0, 1, 4])
        if explicit:
            code += [("const-string", 1, "com.demo.app")]
            code += call(self.SET_PACKAGE, [0, 1])
        code += call(self.SEND, [3, 0]) + [("return-void",)]
        asm.method(A, name, "VL", 5, code)

    def test_implicit_broadcast_with_extras(self):
        asm = DexAsm()
        self.broadcast(asm, "leak", "com.demo.action.CREDENTIALS")
        self.broadcast(asm, "targeted", "com.demo.action.CREDENTIALS", True)
        self.broadcast(asm, "system", "android.intent.action.VIEW")
        self.assertEqual(rules(asm), ["IPC-007"])

    def launch(self, asm, name, key, value, start="startActivity",
               action="com.demo.action.WEBVIEW", explicit=False):
        """startActivity(new Intent(action).putExtra(key, value)); value is
        code that leaves it in v2 (v5 is the method's parameter)."""
        code = value + [("new-instance", 0, INTENT), ("const-string", 1, action)]
        code += call(self.INTENT_INIT, [0, 1], "direct")
        code += [("const-string", 1, key)]
        code += call(self.PUT_EXTRA, [0, 1, 2])
        if explicit:
            code += [("const-string", 1, "com.demo.app")]
            code += call(self.SET_PACKAGE, [0, 1])
        code += call((A, start, "VL", "V"), [4, 0]) + [("return-void",)]
        asm.method(A, name, "VL", 6, code)

    def test_implicit_launch_with_a_secret(self):
        field = [("iget", 2, 4, PW_FIELD)]
        kind = [("iget", 2, 4, TYPE_FIELD)]
        url = concat("http://demo.com/?token=", 5, 2)
        page = concat("http://demo.com/?page=", 5, 2)
        cases = [
            ("key", "access_token", kind, {}, ["IPC-009"]),
            ("value", "data", field, {}, ["IPC-009"]),
            ("url", "url", url, {}, ["IPC-009"]),
            ("service", "url", url, {"start": "startService"}, ["IPC-009"]),
            ("plain", "type", kind, {}, []),
            ("page", "url", page, {}, []),
            ("targeted", "url", url, {"explicit": True}, []),
            ("system", "url", url, {"action": "android.intent.action.VIEW"},
             [])]
        for name, key, value, how, expected in cases:
            with self.subTest(name):
                asm = DexAsm()
                self.launch(asm, name, key, value, **how)
                self.assertEqual(rules(asm), expected)
        # a harmless extra first does not hide the secret one
        asm = DexAsm()
        self.launch(asm, "second", "access_token", kind + [
            ("new-instance", 0, INTENT), ("const-string", 1, "type")] +
            call(self.PUT_EXTRA, [0, 1, 2]))
        self.assertEqual(rules(asm), ["IPC-009"])

    def test_set_result_with_the_incoming_intent(self):
        set_result = (A, "setResult", "VIL", "V")
        asm = DexAsm()
        asm.method(A, "onCreate", "VL", 3, call(GET_INTENT, [1], result=0) +
                   [("const4", 2, -1)] + call(set_result, [1, 2, 0]) +
                   [("return-void",)])
        asm.method(A, "onActivityResult", "VIIL", 5, call(
            set_result, [1, 3, 4]) + [("return-void",)])
        asm.method(A, "fresh", "V", 3, [("new-instance", 0, INTENT),
                                       ("const4", 2, -1)] +
                   call(set_result, [1, 2, 0]) + [("return-void",)])
        # a fresh Intent holding a value copied from the incoming one
        put_int = (INTENT, "putExtra", "LLI", INTENT)
        get_int = (INTENT, "getIntExtra", "ILI", "I")
        asm.method(A, "widget", "V", 4, call(GET_INTENT, [3], result=0) +
                   [("const-string", 1, "id"), ("const4", 2, 0)] +
                   call(get_int, [0, 1, 2], result=2) +
                   [("new-instance", 0, INTENT)] +
                   call(put_int, [0, 1, 2], result=0) + [("const4", 2, -1)] +
                   call(set_result, [3, 2, 0]) + [("return-void",)])
        self.assertEqual(rules(asm), ["IPC-008", "IPC-008"])

    def test_world_readable_file(self):
        readable = (FILE_INIT[0], "setReadable", "ZZZ", "Z")
        asm = DexAsm()
        for name, owner_only in (("world", 0), ("owner", 1)):
            asm.method(A, name, "VL", 3, [("const4", 0, 1), ("const4", 1, owner_only)]
                       + call(readable, [2, 0, 1], result=0) + [("return-void",)])
        self.assertEqual(rules(asm), ["STO-002"])


EV = [r"AES/GCM|AndroidKeyStore|PBKDF2|SecureRandom"]


class OwnCodeTest(unittest.TestCase):
    """OWASP evidence counts only from what the app's code uses."""

    def refs(self):
        rnd = ("Ljava/security/SecureRandom;", "nextBytes", "VL", "V")
        asm = DexAsm()
        for cls, s in ((A, "AES/GCM/NoPadding"),             # the app
                       ("Lorg/conscrypt/Gcm;", "AndroidKeyStore"),  # library
                       ("La/b;", "PBKDF2WithHmacSHA256")):      # R8 output
            asm.method(cls, "run", "V", 2, [
                ("const-string", 0, s),
                ("invoke", "virtual", rnd, [1, 0]), ("return-void",)])
        return dexcode.own_refs(asm.build(), "com.demo.app", EV)

    def test_app_and_obfuscated_classes_count(self):
        refs = self.refs()
        self.assertIn("AES/GCM/NoPadding", refs)
        self.assertIn("PBKDF2WithHmacSHA256", refs)
        self.assertIn("java.security.SecureRandom.nextBytes", refs)

    def test_named_library_class_does_not(self):
        self.assertNotIn("AndroidKeyStore", self.refs())

    def test_library_class_holding_moved_app_code_counts(self):
        # R8 moved an app method into an androidx class: it calls the app
        asm = DexAsm()
        asm.method("Landroidx/core/util/AtomicFile;", "run", "V", 2, [
            ("const-string", 0, "AndroidKeyStore"),
            ("invoke", "static", (A, "use", "VL", "V"), [0]),
            ("return-void",)])
        self.assertIn("AndroidKeyStore",
                      dexcode.own_refs(asm.build(), "com.demo.app", EV))

    def test_real_library_packages_do_not_count(self):
        # kotlin-stdlib's File.isRooted, okio, desugared j$: not R8 output
        asm = DexAsm()
        for cls in ("Lkotlin/io/FilesKt;", "Lokio/Path;",
                    "Lj$/util/Random;"):
            asm.method(cls, "run", "V", 1, [
                ("const-string", 0, "AES/GCM/NoPadding"), ("return-void",)])
        self.assertEqual(
            dexcode.own_refs(asm.build(), "com.demo.app", EV), set())

    def test_launcher_package_is_app_code(self):
        # UnCrackable: package owasp.mstg.*, code in sg.vantagepoint.*
        asm = DexAsm()
        asm.method("Lsg/vantagepoint/a/c;", "run", "V", 1, [
            ("const-string", 0, "AndroidKeyStore"), ("return-void",)])
        dex = asm.build()
        self.assertEqual(dexcode.own_refs(dex, "owasp.mstg.uncrackable1", EV),
                         set())
        self.assertIn("AndroidKeyStore", dexcode.own_refs(
            dex, "owasp.mstg.uncrackable1", EV,
            ["sg.vantagepoint.uncrackable1.MainActivity"]))

    def test_code_host_prefix_keeps_the_owner(self):
        pp = dexcode.package_prefix
        self.assertEqual(pp("com.example.app".split(".")), "com.example.")
        self.assertEqual(pp("io.github.alice.app".split(".")),
                         "io.github.alice.")
        self.assertEqual(pp("com.github.gotify".split(".")),
                         "com.github.gotify.")
        self.assertEqual(pp(["app"]), "")
        # Glide (com.github.bumptech) is not part of com.github.gotify
        asm = DexAsm()
        for cls in ("Lcom/github/bumptech/glide/a;",
                    "Lcom/github/gotify/Main;"):
            asm.method(cls, "run", "V", 1, [
                ("const-string", 0, "AndroidKeyStore" if "gotify" in cls
                 else "AES/GCM/NoPadding"), ("return-void",)])
        self.assertEqual(dexcode.own_refs(asm.build(), "com.github.gotify", EV),
                         {"AndroidKeyStore"})

    def test_jumbo_string_past_64k(self):
        asm = DexAsm()
        for i in range(0x10005):
            asm.string("s%06d" % i)
        asm.method(A, "run", "V", 1, [
            ("const-string/jumbo", 0, "PBKDF2WithHmacSHA1"),
            ("return-void",)])
        self.assertGreater(asm.strings["PBKDF2WithHmacSHA1"], 0xffff)
        self.assertIn("PBKDF2WithHmacSHA1",
                      dexcode.own_refs(asm.build(), "com.demo.app", EV))

    def test_library_only_evidence_is_not_credited(self):
        from masa.apk import AnalysisResult, credit_evidence
        result = AnalysisResult()
        credit_evidence(result, "AndroidKeyStore\nAES/GCM\nhttps://x",
                        "AES/GCM")
        keys = {p.key: p.evidence for p in result.positives}
        self.assertEqual(keys["aead"], "found in app code")
        self.assertIn("https_only", keys)     # not a code practice
        self.assertNotIn("keystore", keys)
        self.assertIn("keystore", result.notes[-1])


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
