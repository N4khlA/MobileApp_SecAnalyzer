"""Where a URL in a dex ends up: compared, opened in the browser, never read
(no request by the app), or anything else (kept)."""

import os
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from masa import dex, native, urlflow  # noqa: E402
from masa.apk import analyze_apk  # noqa: E402
from masa.samples import DexAsm, make_elf64  # noqa: E402

U = "http://www.demo-home.org/about"
A = "Lcom/demo/A;"
B = "Lcom/demo/B;"
STR = "Ljava/lang/String;"
OBJ = "Ljava/lang/Object;"
URI = "Landroid/net/Uri;"
INTENT = "Landroid/content/Intent;"
VIEW = "android.intent.action.VIEW"
EQUALS = (STR, "equals", "ZL", "Z")
CONCAT = (STR, "concat", "LL", STR)
PARSE = (URI, "parse", "LL", URI)
NEW_INTENT = (INTENT, "<init>", "VLL", "V", (STR, URI))
NEW_ACTION = (INTENT, "<init>", "VL", "V", (STR,))
SET_DATA = (INTENT, "setData", "LL", INTENT)
SET_CLASS = (INTENT, "setClassName", "LLL", INTENT)
START = ("Landroid/app/Activity;", "startActivity", "VL", "V")
LOAD = ("Landroid/webkit/WebView;", "loadUrl", "VL", "V")
END = ("return-void",)


def calls(kind, ref, regs, out=None):
    return [("invoke", kind, ref, regs)] + (
        [] if out is None else [("move-result", out)])


def asm(*code, regs=6, **kw):
    a = DexAsm()
    a.method(A, "run", "VL", regs, list(code) + [END], **kw)
    return a


def dropped(a, *others):
    return urlflow.not_requested(a.build(), {U}, [o.build() for o in others])


class NotRequestedTest(unittest.TestCase):
    def assertDropped(self, a, *others):
        self.assertEqual(dropped(a, *others), {U})

    def assertKept(self, a, *others):
        self.assertEqual(dropped(a, *others), set())

    def test_compared(self):
        self.assertDropped(asm(("const-string", 0, U),
                               *calls("virtual", EQUALS, [0, 5], 1)))

    def test_loaded_in_a_web_view(self):
        self.assertKept(asm(("const-string", 0, U),
                            *calls("virtual", LOAD, [5, 0])))

    def test_compared_and_loaded(self):
        self.assertKept(asm(("const-string", 0, U),
                            *calls("virtual", EQUALS, [0, 5], 1),
                            *calls("virtual", LOAD, [5, 0])))

    def test_compared_here_loaded_in_another_method(self):
        a = asm(("const-string", 0, U), *calls("virtual", EQUALS, [0, 5], 1))
        a.method(A, "go", "VL", 3, [("const-string", 0, U),
                                    *calls("virtual", LOAD, [2, 0]), END])
        self.assertKept(a)

    def test_loaded_after_a_branch(self):
        self.assertKept(asm(
            ("const-string", 0, U), *calls("virtual", EQUALS, [0, 5], 1),
            ("if-eqz", 1, "load"), END, ("label", "load"),
            *calls("virtual", LOAD, [5, 0])))

    def test_loaded_in_a_catch_block(self):
        self.assertKept(asm(
            ("const-string", 0, U), ("label", "a"),
            *calls("virtual", EQUALS, [0, 5], 1), ("label", "b"), END,
            ("label", "h"), *calls("virtual", LOAD, [5, 0]),
            catch=("a", "b", "h")))

    def test_register_reused_before_the_load(self):
        self.assertDropped(asm(
            ("const-string", 0, U), *calls("virtual", EQUALS, [0, 5], 1),
            ("const-string", 0, "https://x.demo.org"),
            *calls("virtual", LOAD, [5, 0])))

    def test_opened_in_the_browser(self):
        self.assertDropped(asm(
            ("const-string", 0, U), *calls("static", PARSE, [0], 1),
            ("new-instance", 2, INTENT), ("const-string", 3, VIEW),
            *calls("direct", NEW_INTENT, [2, 3, 1]),
            *calls("virtual", START, [5, 2])))

    def test_browser_url_with_an_appended_part(self):
        self.assertDropped(asm(
            ("const-string", 0, U), *calls("virtual", CONCAT, [0, 5], 0),
            *calls("static", PARSE, [0], 1),
            ("new-instance", 2, INTENT), ("const-string", 3, VIEW),
            *calls("direct", NEW_INTENT, [2, 3, 1])))

    def test_browser_through_set_data(self):
        code = [("new-instance", 2, INTENT), ("const-string", 3, VIEW),
                *calls("direct", NEW_ACTION, [2, 3]), ("const-string", 0, U),
                *calls("static", PARSE, [0], 1),
                *calls("virtual", SET_DATA, [2, 1])]
        self.assertDropped(asm(*code))
        code[1] = ("const-string", 3, "com.demo.DOWNLOAD")
        self.assertKept(asm(*code))

    def test_intent_with_another_action(self):
        # the app's own download service
        self.assertKept(asm(
            ("const-string", 0, U), *calls("static", PARSE, [0], 1),
            ("new-instance", 2, INTENT),
            ("const-string", 4, VIEW), ("const-string", 3, "com.demo.GET"),
            *calls("direct", NEW_INTENT, [2, 3, 1])))

    def test_view_intent_sent_to_the_apps_own_class(self):
        self.assertKept(asm(
            ("const-string", 0, U), *calls("static", PARSE, [0], 1),
            ("new-instance", 2, INTENT), ("const-string", 3, VIEW),
            *calls("direct", NEW_INTENT, [2, 3, 1]),
            ("const-string", 4, "com.demo.WebActivity"),
            *calls("virtual", SET_CLASS, [2, 5, 4])))

    def test_opened_by_a_static_helper(self):
        helper = (B, "openURL", "VLL", "V")
        a = asm(("const-string", 0, U), *calls("static", helper, [0, 5]))
        a.method(B, "openURL", "VLL", 6, [
            *calls("static", PARSE, [4], 1),
            ("new-instance", 2, INTENT), ("const-string", 3, VIEW),
            *calls("direct", NEW_INTENT, [2, 3, 1]), END], static=True)
        self.assertDropped(a)

    def test_loaded_by_a_static_helper(self):
        helper = (B, "openURL", "VLL", "V")
        a = asm(("const-string", 0, U), *calls("static", helper, [0, 5]))
        a.method(B, "openURL", "VLL", 6, [
            *calls("virtual", LOAD, [5, 4]), END], static=True)
        self.assertKept(a)

    def test_helper_that_calls_itself(self):
        helper = (B, "again", "VL", "V")
        a = asm(("const-string", 0, U), *calls("static", helper, [0]))
        a.method(B, "again", "VL", 2, [*calls("static", helper, [1]), END],
                 static=True)
        self.assertKept(a)

    def test_unknown_call_field_and_return(self):
        for code in (calls("virtual", (B, "get", "VL", "V"), [5, 0]),
                     [("sput", 0, (A, "base", STR))],
                     [("iput", 0, 5, (A, "base", STR))],
                     [("return-object", 0)]):
            with self.subTest(code=code):
                self.assertKept(asm(("const-string", 0, U), *code))

    def test_attribute_namespace(self):
        attr = ("Landroid/util/AttributeSet;", "getAttributeValue", "LLL", STR)
        self.assertDropped(asm(
            ("const-string", 0, U), ("const-string", 1, "color"),
            *calls("interface", attr, [5, 0, 1], 2)))

    def test_logged_or_thrown(self):
        log = ("Landroid/util/Log;", "i", "ILL", "I")
        ex = ("Ljava/lang/IllegalStateException;", "<init>", "VL", "V")
        self.assertDropped(asm(
            ("const-string", 0, U), ("const-string", 1, "tag"),
            *calls("static", log, [1, 0]),
            ("new-instance", 2, ex[0]), *calls("direct", ex, [2, 0])))


class UnreadConstantTest(unittest.TestCase):
    FIELD = (B, "CODES_URL", STR)

    def test_never_read(self):
        a = asm()
        a.static_string(self.FIELD, U)
        self.assertEqual(dropped(a), {U})

    def test_read(self):
        a = asm(("sget", 0, self.FIELD), *calls("virtual", LOAD, [5, 0]))
        a.static_string(self.FIELD, U)
        self.assertEqual(dropped(a), set())

    def test_read_from_another_dex(self):
        a = asm()
        a.static_string(self.FIELD, U)
        reader = asm(("sget", 0, self.FIELD), *calls("virtual", LOAD, [5, 0]))
        self.assertEqual(dropped(a, reader), set())

    def test_neither_in_code_nor_a_constant(self):
        # an annotation's value, Retrofit's @GET("http://...") for one
        a = asm()
        a.string(U)
        self.assertEqual(dropped(a), set())


class BrokenDexTest(unittest.TestCase):
    def test_not_a_dex(self):
        self.assertEqual(urlflow.not_requested(b"junk", {U}), set())


class ScanTest(unittest.TestCase):
    """The filter in a whole APK scan."""

    def scan(self, a, libs=()):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.apk")
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("AndroidManifest.xml",
                           '<manifest package="com.demo"><application/>'
                           '</manifest>')
                z.writestr("classes.dex", a.build())
                for name, data in libs:
                    z.writestr(name, data)
            res = analyze_apk(path, use_decompiler=False)
        return [f.snippet for f in res.findings if f.rule.id == "NET-001"]

    def test_link_and_endpoint(self):
        api = "http://api.demo-home.org/v1/login"
        self.assertEqual(self.scan(asm(
            ("const-string", 0, U), *calls("virtual", EQUALS, [0, 5], 1),
            ("const-string", 0, api), *calls("virtual", LOAD, [5, 0]))),
            [api])

    def test_brotli_dictionary(self):
        text = b'timedownlifeleftback x <img src="http://.jpg|right|thumb" '
        blob = text + b"a" * (dex.BROTLI_SIZE - len(text))
        after = b"\0http://api.demo-home.org/v1/x\0"
        so = make_elf64(b"\0" * 64 + blob + after)
        self.assertEqual(self.scan(asm(), [("lib/arm64-v8a/liba.so", so)]),
                         ["http://api.demo-home.org/v1/x"])
        self.assertNotIn("timedown", " ".join(native.extract_strings(so)))

    def test_brotli_dictionary_in_a_dex(self):
        third = dex.BROTLI_SIZE // 3
        parts = [("timedownlifeleftback" + "a" * third)[:third],
                 ('of <a href="x"> http://www.icon" ' + "b" * third)[:third],
                 "c" * third]
        a = asm(*[("const-string", 0, p) for p in parts])
        a.string("http://api.demo-home.org/v1/x")
        self.assertEqual(self.scan(a), ["http://api.demo-home.org/v1/x"])


if __name__ == "__main__":
    unittest.main()
