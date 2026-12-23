"""Function attribution and references (masa.a64, masa.ioscode) on binaries
built by samples.MachOAsm."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from masa import a64, ioscode, macho  # noqa: E402
from masa.rules import BY_ID  # noqa: E402
from masa.samples import MachOAsm  # noqa: E402


class A64Test(unittest.TestCase):
    def test_bl(self):
        self.assertEqual(a64.bl_target(0x94000002, 0x1000), 0x1008)
        self.assertEqual(a64.bl_target(0x97FFFFFF, 0x1000), 0xFFC)
        self.assertIsNone(a64.bl_target(0xD65F03C0, 0x1000))

    def test_adrp(self):
        self.assertEqual(a64.adrp(0x90000001, 0x1000), (1, 0x1000))
        self.assertEqual(a64.adrp(0xB0000001, 0x1234), (1, 0x2000))
        self.assertEqual(a64.adrp(0xF0FFFFE0, 0x5000), (0, 0x4000))
        self.assertIsNone(a64.adrp(0x91000000, 0x1000))

    def test_add_and_ldr(self):
        self.assertEqual(a64.add_imm(0x91004021), (1, 1, 0x10))
        self.assertIsNone(a64.add_imm(0xF9400421))
        self.assertEqual(a64.add_imm(0x91400421), (1, 1, 0x1000))  # lsl #12
        self.assertEqual(a64.ldr_imm64(0xF9400421), (1, 1, 8))
        self.assertIsNone(a64.ldr_imm64(0x91004021))

    def test_adr_and_b(self):
        self.assertEqual(a64.adr(0x10FFE9E3, 0x1000F085C), (3, 0x1000F0598))
        self.assertEqual(a64.b_target(0x14000082, 0x1000F0864), 0x1000F0A6C)
        self.assertIsNone(a64.b_target(0x94000082, 0x1000))   # bl, not b
        self.assertIsNone(a64.adr(0x90000001, 0x1000))        # adrp

    def test_branch_reg(self):
        self.assertEqual(a64.branch_reg(0xD63F0100), ("blr", 8))
        self.assertEqual(a64.branch_reg(0xD61F0200), ("br", 16))
        self.assertEqual(a64.branch_reg(0xD65F03C0), ("ret", 30))

    def test_mov_wide_and_reg(self):
        self.assertEqual(a64.mov_wide(0xD2824680), (0, "z", 0x1234, 0))
        self.assertEqual(a64.mov_wide(0xF2B579A0), (0, "k", 0xABCD, 16))
        self.assertEqual(a64.mov_wide(0x92800000), (0, "n", 0, 0))
        self.assertEqual(a64.mov_reg(0xAA0203E1), (1, 2))
        self.assertEqual(a64.mov_reg(0x910003FD), (29, 31))   # mov x29, sp
        self.assertIsNone(a64.mov_reg(0x91004021))            # add #0x10

    def test_mov_wide32(self):
        self.assertEqual(a64.mov_wide32(0x528929C0), (0, "z", 0x494E, 0))
        self.assertEqual(a64.mov_wide32(0x72A009C0), (0, "k", 0x4E, 16))
        self.assertIsNone(a64.mov_wide32(0xD2824680))         # 64-bit

    def test_orr_imm_and_sub(self):
        self.assertEqual(a64.orr_imm(0xB2410101), (1, 8, 1 << 63))
        self.assertEqual(a64.sub_imm(0xD1008101), (1, 8, 0x20))

    def test_mem64(self):
        self.assertEqual(a64.mem64(0xF90007E0), ("str", (0,), 31, 8, "offset"))
        self.assertEqual(a64.mem64(0xF94007E2), ("ldr", (2,), 31, 8, "offset"))
        self.assertEqual(a64.mem64(0xF81F83A0), ("str", (0,), 29, -8, "offset"))
        self.assertEqual(a64.mem64(0xF85F83A1), ("ldr", (1,), 29, -8, "offset"))
        self.assertEqual(a64.mem64(0xA9BF7BFD), ("stp", (29, 30), 31, -16, "pre"))
        self.assertEqual(a64.mem64(0xA8C17BFD), ("ldp", (29, 30), 31, 16, "post"))
        self.assertEqual(a64.mem64(0xA9014FF4), ("stp", (20, 19), 31, 16, "offset"))
        self.assertIsNone(a64.mem64(0xB9400000))              # 32-bit ldr

    def test_never_raises_on_any_word(self):  # Review Focus 2
        import random
        rnd = random.Random(7)
        for _ in range(20000):
            w = rnd.getrandbits(32)
            for f in (a64.mov_wide, a64.mov_reg, a64.orr_imm, a64.sub_imm,
                      a64.mem64, a64.branch_reg):
                f(w)
            a64.adr(w, 0x100000000)
            a64.b_target(w, 0x100000000)


class IosCodeTest(unittest.TestCase):
    def test_refs_find_calls_selectors_classes_constants_strings(self):
        asm = MachOAsm()
        asm.objc_class("LoginVC", {"save:": [
            ("adrp_ldr", 0, "got", "_kSecAttrAccessibleAlways"),
            ("bl", "_SecItemAdd"), ("adrp_ldr", 0, "class", "UIWebView"),
            ("bl_objc", "setString:"), ("adrp_add", 2, "cfstring", "password"),
            ("adrp_add", 3, "cstring", "http://x.test/"), ("ret",)]})
        m = macho.parse(asm.build())
        fn = next(f for f in ioscode.functions(m) if f.name == "LoginVC -save:")
        r = ioscode.refs(m, fn)
        self.assertIn("_SecItemAdd", r.calls)
        self.assertIn("setString:", r.selectors)
        self.assertIn("UIWebView", r.classes)
        self.assertIn("_kSecAttrAccessibleAlways", r.constants)
        self.assertIn("password", r.strings)
        self.assertIn("http://x.test/", r.strings)

    def test_refs_stay_inside_their_function(self):
        asm = MachOAsm()
        asm.function("_a", [("bl", "_CC_MD5"), ("ret",)])
        asm.function("_b", [("bl", "_CC_SHA1"), ("ret",)])
        fns = {f.name: f for f in ioscode.functions(macho.parse(asm.build()))}
        m = macho.parse(asm.build())
        self.assertEqual(ioscode.refs(m, fns["_a"]).calls, {"_CC_MD5"})
        self.assertEqual(ioscode.refs(m, fns["_b"]).calls, {"_CC_SHA1"})

    def test_stripped_function_gets_sub_name(self):  # Review Focus 4
        asm = MachOAsm()
        asm.function("_x", [("bl", "_CC_MD5"), ("ret",)], stripped=True)
        names = [f.name for f in ioscode.functions(macho.parse(asm.build()))]
        self.assertTrue(any(n.startswith("sub_") for n in names))

    def test_stripped_callee_is_attributed_to_its_callers_class(self):
        asm = MachOAsm()
        asm.function("impl", [("bl", "_CC_MD5"), ("ret",)], stripped=True)
        asm.objc_class("_TtC11iGoat_Swift7LoginVC",
                       {"loginTapped:": [("call", "impl"), ("ret",)]})
        names = [f.name for f in ioscode.functions(macho.parse(asm.build()))]
        self.assertTrue(any(n.startswith("iGoat_Swift.LoginVC sub_")
                            for n in names), names)

    def _named(self, asm):
        m = macho.parse(asm.build())
        return m, ioscode.functions(m)

    def test_thunk_target_takes_the_thunk_name(self):
        asm = MachOAsm()
        asm.function("_impl", [("bl", "_CC_MD5"), ("ret",)], stripped=True)
        asm.function("_impl2", [("bl", "_CC_SHA1"), ("ret",)], stripped=True)
        asm.function("_tramp", [("blr", 3), ("ret",)], stripped=True)
        asm.objc_class("LoginVC", {"login:": [("adr", 3, "_impl"), ("b", "_tramp")]})
        asm.objc_class("SaveVC", {"save:": [("adr", 3, "_impl2"), ("b", "_tramp")]})
        m, fns = self._named(asm)
        by_call = {c: f.name for f in fns for c in ioscode.refs(m, f).calls}
        self.assertEqual(by_call["_CC_MD5"], "LoginVC -login:")
        self.assertEqual(by_call["_CC_SHA1"], "SaveVC -save:")
        tramp = [f for f in fns if f.name == "sub_%x" % f.start]
        self.assertEqual(len(tramp), 1)       # shared by two classes: unnamed

    def test_closure_by_adr_is_attributed(self):
        asm = MachOAsm()
        asm.function("_closure", [("bl", "_CCCrypt"), ("ret",)], stripped=True)
        asm.objc_class("CryptoVC", {"go": [("adr", 0, "_closure"),
                                           ("bl", "_dispatch_async"), ("ret",)]})
        m = macho.parse(asm.build())
        f = [f for f in ioscode.functions(m)
             if "_CCCrypt" in ioscode.refs(m, f).calls][0]
        self.assertTrue(f.name.startswith("CryptoVC sub_"))

    def test_adr_literal_is_a_reference(self):
        asm = MachOAsm()
        asm.objc_class("A", {"f": [("adr", 0, "cstring:http://x.test/a"), ("ret",)]})
        m = macho.parse(asm.build())
        self.assertIn("http://x.test/a",
                      ioscode.refs(m, ioscode.functions(m)[0]).strings)

    def test_swift_symbol_demangled(self):
        self.assertEqual(ioscode.demangle(
            "_$s7DVIA_v224DeviceLogsViewControllerC12signupTappedyyypF"),
            "DVIA_v2.DeviceLogsViewController.signupTapped")
        self.assertEqual(ioscode.demangle(
            "_$s7DVIA_v222KeychainViewControllerC06saveInC6TappedyyypF"),
            "DVIA_v2.KeychainViewController")
        self.assertEqual(ioscode.demangle("_helper"), "_helper")

    def test_swift_class_name(self):
        self.assertEqual(ioscode.swift_class_name("_TtC11iGoat_Swift7LoginVC"),
                         "iGoat_Swift.LoginVC")
        self.assertEqual(ioscode.swift_class_name("LoginVC"), "LoginVC")

    def test_app_class_by_swift_module_and_objc_prefix(self):
        self.assertTrue(ioscode.is_app_class("_TtC11iGoat_Swift7LoginVC",
                                             "iGoat_Swift"))
        self.assertFalse(ioscode.is_app_class("_TtC10RealmSwift5Realm",
                                              "iGoat_Swift"))
        self.assertFalse(ioscode.is_app_class("AFHTTPSessionManager",
                                              "iGoat_Swift"))
        self.assertTrue(ioscode.is_app_class("LoginViewController",
                                             "iGoat_Swift"))
        self.assertTrue(ioscode.is_app_class("PFirstViewController",
                                             "iGoat_Swift"))

    def test_library_prefixes_for_rncryptor_and_google_analytics(self):
        self.assertFalse(ioscode.is_app_class("RNDecryptor", "DVIA_v2"))
        self.assertFalse(ioscode.is_app_class("GAISqlStore", "DVIA_v2"))

    def test_block_owner_is_its_method_class(self):
        name = "___49-[CBL_SQLiteStorage actionToChangeEncryptionKey:]_block_invoke.184"
        self.assertFalse(ioscode._is_app(name, "DVIA_v2"))
        self.assertTrue(ioscode._is_app("___22-[LoginVC go:]_block_invoke", "D"))


def _scan(code, cls="LoginVC", sel="save:", module="Demo", imports=(), **kw):
    asm = MachOAsm()
    if imports:              # imported, but not called by the tested method
        asm.function("_other", [("bl", i) for i in imports] + [("ret",)],
                     stripped=True)
    asm.objc_class(cls, {sel: list(code) + [("ret",)]})
    return ioscode.analyze(asm.build(**kw), "Payload/Demo.app/Demo", BY_ID,
                           module)


def _ids(code, **kw):
    return sorted(f.rule.id for f in _scan(code, **kw)[0])


DEFAULTS = [("adrp_ldr", 0, "class", "NSUserDefaults"),
            ("adrp_ldr", 1, "sel", "standardUserDefaults"),
            ("bl", "_objc_msgSend"), ("mov_reg", 19, 0)]
TEXT = [("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend")]
SET_OBJ = [("adrp_ldr", 1, "sel", "setObject:forKey:"), ("bl", "_objc_msgSend")]


class StorageChecksTest(unittest.TestCase):
    def test_keychain_always_must_be_in_the_query(self):
        self.assertEqual(_ids([("adrp_ldr", 0, "got", "_kSecAttrAccessibleAlways"),
                               ("bl", "_SecItemAdd")]), ["STO-008"])
        self.assertEqual(_ids([("adrp_ldr", 9, "got", "_kSecAttrAccessibleAlways"),
                               ("bl", "_free"), ("bl", "_SecItemAdd")]), [])

    def test_no_protection_writing_option(self):
        self.assertEqual(_ids([("mov", 3, 0x10000000),
                               ("adrp_ldr", 1, "sel", "writeToFile:options:error:"),
                               ("bl", "_objc_msgSend")]), ["STO-009"])

    def test_credential_key_in_user_defaults(self):
        code = DEFAULTS + [("mov_reg", 0, 19),
                           ("adrp_add", 2, "cfstring", "53cr3tP"),
                           ("adrp_add", 3, "cfstring", "password")] + SET_OBJ
        self.assertEqual(_ids(code), ["STO-006"])

    def test_swift_pin_key_in_user_defaults(self):
        code = DEFAULTS + [
            ("swift_str", 0, "PIN"),
            ("bl", "_$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF"),
            ("mov_reg", 3, 0), ("mov_reg", 0, 19)] + SET_OBJ
        self.assertEqual(_ids(code), ["STO-006"])

    def test_input_value_in_user_defaults(self):
        code = DEFAULTS + TEXT + [("mov_reg", 2, 0), ("mov_reg", 0, 19),
                                  ("adrp_add", 3, "cfstring", "DemoValue")] + SET_OBJ
        self.assertEqual(_ids(code), ["STO-006"])

    def test_key_carrying_several_strings_is_not_judged(self):
        # a debug Swift build smears a function's strings over its values
        code = DEFAULTS + [
            ("adrp_add", 0, "cfstring", "Please enter a password"),
            ("adrp_add", 1, "cfstring", "loggedIn"),
            ("bl", "_$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF"),
            ("mov_reg", 3, 0), ("mov_reg", 0, 19)] + SET_OBJ
        self.assertEqual(_ids(code), [])

    def test_plain_default_is_not_reported(self):
        code = DEFAULTS + [("mov_reg", 0, 19), ("adrp_add", 2, "cfstring", "dark"),
                           ("adrp_add", 3, "cfstring", "theme")] + SET_OBJ
        self.assertEqual(_ids(code), [])

    def test_plist_written_with_a_password(self):
        code = [("adrp_ldr", 0, "class", "NSMutableDictionary"),
                ("bl", "_objc_alloc_init"), ("mov_reg", 19, 0)] + TEXT + [
                ("mov_reg", 2, 0), ("mov_reg", 0, 19),
                ("adrp_add", 3, "cfstring", "password"),
                ("adrp_ldr", 1, "sel", "setValue:forKey:"), ("bl", "_objc_msgSend"),
                ("mov_reg", 0, 19), ("adrp_ldr", 1, "sel", "writeToFile:atomically:"),
                ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["STO-007"])

    def test_encrypted_input_written_to_file_is_not_reported(self):
        # DVIA: RNCryptor output keeps the input's labels in a may-analysis
        code = [("adrp_ldr", 19, "class", "RNEncryptor")] + TEXT + [
                ("mov_reg", 2, 0), ("mov_reg", 0, 19),
                ("adrp_ldr", 1, "sel", "encryptData:withSettings:password:error:"),
                ("bl", "_objc_msgSend"),
                ("adrp_ldr", 1, "sel", "writeToFile:atomically:"),
                ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), [])

    def test_pasteboard_gets_input(self):
        code = [("adrp_ldr", 0, "class", "UIPasteboard"),
                ("adrp_ldr", 1, "sel", "generalPasteboard"), ("bl", "_objc_msgSend"),
                ("mov_reg", 19, 0)] + TEXT + [
                ("mov_reg", 2, 0), ("mov_reg", 0, 19),
                ("adrp_ldr", 1, "sel", "setString:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["PRI-004"])

    def test_sqlite_open_without_key(self):
        code = [("adrp_add", 1, "cstring",
                 "CREATE TABLE IF NOT EXISTS creds (id INTEGER)"),
                ("bl", "_sqlite3_open")]
        found = _scan(code)[0]
        self.assertEqual([f.rule.id for f in found], ["STO-004"])
        self.assertIn("creds", found[0].snippet)
        self.assertEqual(_ids(code, imports=["_sqlite3_key"]), [])

    def test_store_checks_skip_library_code(self):  # Review Focus 4
        for cls in ("YDBStore", "CBLStore", "RLMStore"):
            self.assertEqual(_ids([("bl", "_sqlite3_open")], cls=cls), [])

    def test_core_data_password(self):
        code = [("adrp_ldr", 1, "sel",
                 "insertNewObjectForEntityForName:inManagedObjectContext:"),
                ("bl", "_objc_msgSend"), ("mov_reg", 19, 0)] + TEXT + [
                ("mov_reg", 2, 0), ("mov_reg", 0, 19),
                ("adrp_ldr", 1, "sel", "setPassword:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["STO-004"])

    def test_yap_and_couchbase_without_keys(self):
        self.assertEqual(_ids([("adrp_ldr", 0, "class", "YapDatabase"),
                               ("adrp_ldr", 1, "sel", "initWithPath:"),
                               ("bl", "_objc_msgSend")]), ["STO-004"])
        self.assertEqual(_ids([("adrp_ldr", 1, "sel", "databaseNamed:error:"),
                               ("bl", "_objc_msgSend")]), ["STO-004"])

    def test_realm_without_a_key(self):
        swift = [("bl", "_$s10RealmSwift0A0VACyKcfC")]
        objc = [("adrp_ldr", 0, "class", "RLMRealm"),
                ("adrp_ldr", 1, "sel", "defaultRealm"), ("bl", "_objc_msgSend")]
        key = [("adrp_ldr", 1, "sel", "setEncryptionKey:"),
               ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(swift), ["STO-004"])
        self.assertEqual(_ids(objc), ["STO-004"])
        self.assertEqual(_ids(objc + key), [])
        self.assertEqual(_ids(swift, imports=[
            "_$s10RealmSwift0A0V13ConfigurationV13encryptionKey"
            "10Foundation4DataVSgvs"]), [])
        self.assertEqual(_ids([("bl", "_$s10RealmSwift0A0V13Configuration"
                                      "V7fileURLAE0F0VSg_tcfC")]), [])
        # Realm's own classes, and a type that only mentions one
        self.assertEqual(_ids(objc, cls="RLMStore"), [])
        self.assertEqual(_ids(objc[:1] + [("bl", "_free")]), [])


class CallChecksTest(unittest.TestCase):
    def test_md5_call(self):
        self.assertEqual(_ids([("bl", "_CC_MD5")]), ["CRY-002"])
        self.assertEqual(_ids([("adrp_add", 0, "cfstring", "CC_MD5")]), [])

    def test_cryptokit_insecure_md5_and_sha1(self):
        self.assertEqual(_ids([("bl", "_$s9CryptoKit8InsecureO3MD5V4hash4dataAE6DigestVx_tAA12DataProtocolRzlFZ")]),
                         ["CRY-002"])
        self.assertEqual(_ids([("bl", "_$s9CryptoKit8InsecureO4SHA1V4hash4dataAE6DigestVx_tAA12DataProtocolRzlFZ")]),
                         ["CRY-003"])
        self.assertEqual(_ids([("bl", "_CC_SHA1")]), ["CRY-003"])
        self.assertEqual(_ids([("bl", "_CC_SHA256")]), [])

    def test_streaming_md5_and_sha1(self):  # review: CC_MD5_Init etc.
        self.assertEqual(_ids([("bl", "_CC_MD5_Init"), ("bl", "_CC_MD5_Final")]),
                         ["CRY-002"])
        self.assertEqual(_ids([("bl", "_CC_SHA1_Update")]), ["CRY-003"])
        self.assertEqual(_ids([("bl", "_CC_MD5_Something")]), [])

    def test_keychain_always_in_secitemadd(self):
        always = ("adrp_ldr", 0, "got", "_kSecAttrAccessibleAlways")
        self.assertEqual(_ids([always, ("bl", "_SecItemAdd")]), ["STO-008"])
        self.assertEqual(_ids([always]), [])
        self.assertEqual(_ids([("adrp_ldr", 0, "got",
                                "_kSecAttrAccessibleWhenUnlocked"),
                               ("bl", "_SecItemAdd")]), [])

    def test_file_protection_none(self):
        none = ("adrp_ldr", 0, "got", "_NSFileProtectionNone")
        write = ("bl_objc", "setAttributes:ofItemAtPath:error:")
        self.assertEqual(_ids([none, write]), ["STO-009"])
        self.assertEqual(_ids([none, ("bl_objc",
                                      "createFileAtPath:contents:attributes:")]),
                         ["STO-009"])
        self.assertEqual(_ids([("adrp_ldr", 0, "got",
                                "_NSFileProtectionComplete"), write]), [])

    def test_url_file_protection_none(self):  # review: URL resource path
        self.assertEqual(_ids([
            ("adrp_ldr", 0, "got", "_NSURLFileProtectionNone"),
            ("adrp_ldr", 1, "got", "_NSURLFileProtectionKey"),
            ("bl_objc", "setResourceValue:forKey:error:")]), ["STO-009"])

    def test_file_protection_none_compared_is_not_set(self):
        # CocoaLumberjack compares a level against None (isEqualToString:)
        none = ("adrp_ldr", 0, "got", "_NSFileProtectionNone")
        self.assertEqual(_ids([none, ("bl_objc", "isEqualToString:")]), [])

    def test_file_protection_chosen_from_several_is_not_set(self):
        # Couchbase Lite maps an option to one of the classes, then sets it
        self.assertEqual(_ids([
            ("adrp_ldr", 0, "got", "_NSFileProtectionNone"),
            ("adrp_ldr", 1, "got", "_NSFileProtectionComplete"),
            ("bl_objc", "setAttributes:ofItemAtPath:error:")]), [])

    def test_uiwebview_class_ref(self):
        self.assertEqual(_ids([("adrp_ldr", 0, "class", "UIWebView")]),
                         ["NET-020"])
        self.assertEqual(_ids([("adrp_ldr", 0, "class", "WKWebView")]), [])

    def test_snippet_names_method(self):
        f = _scan([("bl", "_CC_MD5")])[0][0]
        self.assertTrue(f.snippet.startswith("LoginVC -save:"), f.snippet)
        self.assertEqual(f.file, "Payload/Demo.app/Demo")

    def test_one_finding_per_rule_and_function(self):
        self.assertEqual(_ids([("bl", "_CC_MD5"), ("bl", "_CC_MD5")]),
                         ["CRY-002"])

    def test_root_detection_evidence_from_app_class_only(self):
        self.assertIn("root_detection",
                      _scan([], cls="SecurityCheck", sel="isJailbroken")[1])
        self.assertNotIn("root_detection",
                         _scan([], cls="FIRJailbreak", sel="isJailbroken")[1])

    def test_root_detection_evidence_from_app_strings(self):
        keys = _scan([("adrp_add", 0, "cstring", "/Applications/Cydia.app is jailbroken")])[1]
        self.assertIn("root_detection", keys)

    def test_obfuscation_evidence(self):
        asm = MachOAsm()
        for name in ("a", "b", "cd"):
            asm.objc_class(name, {"x": [("ret",)]})
        self.assertIn("obfuscation", ioscode.analyze(
            asm.build(), "Demo", BY_ID, "Demo")[1])

    def test_encrypted_not_analysed(self):  # Review Focus 5
        self.assertEqual(ioscode.analyze(MachOAsm().build(encrypted=True),
                                         "Demo", BY_ID, "Demo"),
                         ([], set(), False))

    def test_corrupt_and_foreign_input_not_analysed(self):
        asm = MachOAsm()
        asm.function("_f", [("ret",)])
        data = asm.build()
        self.assertEqual(ioscode.analyze(data[:600], "Demo", BY_ID, "Demo"),
                         ([], set(), False))
        self.assertEqual(ioscode.analyze(b"PK\x03\x04", "Demo", BY_ID, "Demo"),
                         ([], set(), False))
        self.assertTrue(ioscode.analyze(data, "Demo", BY_ID, "Demo")[2])

    def test_memory_error_means_not_analysed(self):  # review: backstop
        from unittest import mock
        with mock.patch.object(macho, "parse", side_effect=MemoryError):
            self.assertEqual(ioscode.analyze(b"x", "Demo", BY_ID, "Demo"),
                             ([], set(), False))

    def test_binary_without_code_not_analysed(self):
        from masa.samples import make_macho64
        self.assertFalse(ioscode.analyze(make_macho64(b"CC_MD5\0"), "Demo",
                                         BY_ID, "Demo")[2])


if __name__ == "__main__":
    unittest.main()


class CryptoChecksTest(unittest.TestCase):
    def test_algorithm_and_mode(self):
        self.assertEqual(_ids([("mov", 1, 1), ("bl", "_CCCrypt")]), ["CRY-001"])
        self.assertEqual(_ids([("mov", 1, 4), ("bl", "_CCCrypt")]), ["CRY-004"])
        self.assertEqual(_ids([("mov", 1, 0), ("mov", 2, 3), ("bl", "_CCCrypt")]), ["CRY-005"])
        self.assertEqual(_ids([("mov", 1, 0), ("mov", 2, 1), ("bl", "_CCCrypt")]), [])

    def test_literal_key_and_iv(self):
        self.assertEqual(_ids([("adrp_add", 3, "cstring", "abcdefghijklmnop"),
                               ("bl", "_CCCrypt")]), ["CRY-008"])
        self.assertEqual(_ids([("adrp_add", 5, "cstring", "0000000000000000"),
                               ("bl", "_CCCryptorCreate")]), ["CRY-006"])

    def test_swift_literal_key_through_data(self):
        self.assertEqual(_ids([("swift_str", 0, "abcdefghijklmnop"),
                               ("bl", "_$sSy10FoundationE4data5using20allowLossyConversionAA4DataVSgSSAAE8EncodingV_SbtF"),
                               ("mov_reg", 3, 0), ("bl", "_CCCrypt")]), ["CRY-008"])

    def test_input_key_is_not_a_literal_key(self):
        self.assertEqual(_ids(TEXT + [("mov_reg", 3, 0), ("bl", "_CCCrypt")]), [])

    def test_pbkdf2_with_sha1(self):
        self.assertEqual(_ids([("mov", 5, 1), ("bl", "_CCKeyDerivationPBKDF")]), ["CRY-003"])
        self.assertEqual(_ids([("mov", 5, 3), ("bl", "_CCKeyDerivationPBKDF")]), [])

    def test_hardcoded_password_argument(self):
        code = [("adrp_add", 4, "cfstring", "@daloq3as$qweasdlasasjdnj"),
                ("adrp_ldr", 1, "sel", "encryptData:withSettings:password:error:"),
                ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["SEC-009"])
        code[0] = ("adrp_add", 2, "cfstring", "@daloq3as$qweasdlasasjdnj")   # data, not password
        self.assertEqual(_ids(code), [])

    def test_hardcoded_password_only_in_app_code(self):
        code = [("adrp_add", 2, "cfstring", "hunter22"),
                ("adrp_ldr", 1, "sel", "setPassword:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["SEC-009"])
        self.assertEqual(_ids(code, cls="AFURLHelper"), [])


class FlowChecksTest(unittest.TestCase):
    def test_log_of_input_and_of_secret_format(self):
        self.assertEqual(_ids(TEXT + [("bl", "_$s10Foundation5NSLogyySS_s7CVarArg_pdtF")]),
                         ["LOG-001"])
        self.assertEqual(_ids([("adrp_add", 0, "cfstring", "password: %@"),
                               ("bl", "_NSLog")]), ["LOG-001"])
        self.assertEqual(_ids([("adrp_add", 0, "cfstring", "started"),
                               ("bl", "_NSLog")]), [])

    def test_log_vararg_on_the_stack(self):  # Review Focus 5
        self.assertEqual(_ids(TEXT + [("str", 0, 31, 0), ("mov", 1, 0),
                                      ("adrp_add", 0, "cfstring", "user %@"),
                                      ("bl", "_NSLog")]), ["LOG-001"])

    def test_log_vararg_through_a_copy_of_sp(self):  # clang -O0
        self.assertEqual(_ids([("adrp_add", 8, "cfstring", "password=hunter2"),
                               ("mov_reg", 9, 31), ("str", 8, 9, 0),
                               ("adrp_add", 0, "cfstring", "user %@"),
                               ("bl", "_NSLog")]), ["LOG-001"])

    def test_input_into_html(self):
        self.assertEqual(_ids(TEXT + [("mov_reg", 2, 0),
                                      ("adrp_ldr", 1, "sel", "loadHTMLString:baseURL:"),
                                      ("bl", "_objc_msgSend")]), ["NET-018"])
        self.assertEqual(_ids([("adrp_add", 2, "cfstring", "<b>hi</b>"),
                               ("adrp_ldr", 1, "sel", "loadHTMLString:baseURL:"),
                               ("bl", "_objc_msgSend")]), [])

    def test_input_into_sql(self):
        code = TEXT + [("bl", "_$sSS6appendyySSF"), ("mov_reg", 1, 0),
                       ("bl", "_sqlite3_prepare_v2")]
        self.assertEqual(_ids(code), ["INP-001"])
        self.assertEqual(_ids([("adrp_add", 1, "cstring", "SELECT id FROM creds WHERE username=?"),
                               ("bl", "_sqlite3_prepare_v2")]), [])

    def test_cleartext_url_reaches_constructor(self):
        found = _scan([("swift_str", 0, "http://localhost:8080/igoat/token?username="),
                       ("bl", "_$s10Foundation3URLV6stringACSgSSh_tcfC")])[0]
        self.assertEqual([f.rule.id for f in found], ["NET-001"])
        self.assertIn("localhost:8080/igoat/token", found[0].snippet)
        self.assertEqual(_ids([("adrp_add", 2, "cfstring", "http://localhost/x"),
                               ("adrp_ldr", 1, "sel", "URLWithString:"),
                               ("bl", "_objc_msgSend")], cls="CBLReachability"), [])

    def test_library_logs_are_not_the_apps(self):
        code = [("adrp_add", 0, "cfstring", "Start session called with apiKey %@"),
                ("bl", "_NSLog")]
        self.assertEqual(_ids(code), ["LOG-001"])
        self.assertEqual(_ids(code, cls="FlurrySession"), [])


HOME = "http://www.demo-home.org/about"
URL_INIT = "_$s10Foundation3URLV6stringACSgSSh_tcfC"


def _nsurl(text, keep=19):      # keep = [NSURL URLWithString: text]
    return [("adrp_ldr", 0, "class", "NSURL"), ("adrp_add", 2, "cfstring", text),
            ("adrp_ldr", 1, "sel", "URLWithString:"), ("bl", "_objc_msgSend"),
            ("mov_reg", keep, 0)]


def _send(sel, arg=19):
    return [("mov_reg", 2, arg), ("mov", 0, 0), ("adrp_ldr", 1, "sel", sel),
            ("bl", "_objc_msgSend")]


def _swift_url(text):
    """let url = URL(string: text)!, optimised: the Optional<URL> is built in
    a buffer below sp (x20), then taken into another one (x19)."""
    return [("bl", "_$s10Foundation3URLVMa"), ("mov_reg", 23, 0),
            ("mov_reg", 9, 31), ("word", 0xCB080134),     # sub x20, x9, x8
            ("mov_reg", 31, 20),
            ("mov_reg", 9, 31), ("word", 0xCB080133),     # sub x19, x9, x8
            ("mov_reg", 31, 19),
            ("swift_str", 0, text), ("mov_reg", 8, 20), ("bl", URL_INIT),
            ("mov_reg", 0, 19), ("mov_reg", 1, 20), ("mov_reg", 2, 23),
            ("blr", 8),                                   # initializeWithTake
            ("mov_reg", 20, 19),
            ("bl", "_$s10Foundation3URLV19_bridgeToObjectiveCSo5NSURLCyF"),
            ("mov_reg", 19, 0)]


class OpenedLinkTest(unittest.TestCase):
    """An http:// link only handed to Safari is not a request by the app."""

    def test_opened_in_safari(self):
        self.assertEqual(_ids(_nsurl(HOME) + _send("openURL:")), [])
        self.assertEqual(_ids(_nsurl(HOME) + _send("canOpenURL:") + _send(
            "openURL:options:completionHandler:")), [])

    def test_opened_and_also_requested(self):
        for sel in ("requestWithURL:", "dataTaskWithURL:", "fetchFrom:"):
            with self.subTest(sel=sel):
                self.assertEqual(_ids(_nsurl(HOME) + _send("openURL:") +
                                      _send(sel)), ["NET-001"])

    def test_another_link_is_the_one_opened(self):
        api = "http://api.demo-home.org/login"
        found = _scan(_nsurl(api, 21) + _nsurl(HOME) + _send("openURL:") +
                      _send("fetchFrom:", 21))[0]
        self.assertEqual([f.match for f in found], [api])

    def test_never_seen_opened(self):
        self.assertEqual(_ids(_nsurl(HOME)), ["NET-001"])

    def test_swift_url_opened(self):
        self.assertEqual(_ids(_swift_url(HOME) + _send(
            "openURL:options:completionHandler:")), [])

    def test_swift_url_passed_on(self):
        self.assertEqual(_ids(_swift_url(HOME) + _send("openURL:") + _send(
            "fetchFrom:")), ["NET-001"])

    def test_cookies_looked_up(self):
        # what is done with the cookies is not done with the URL
        self.assertEqual(_ids(_swift_url(HOME) + _send("cookiesForURL:") + [
            ("mov_reg", 19, 0)] + _send("showCookies:")), [])

    def test_class_loaded_after_the_url(self):
        # x1 still holds the URL when Swift asks for UIApplication's class
        self.assertEqual(_ids(_swift_url(HOME) + [
            ("mov_reg", 1, 19), ("adrp_ldr", 0, "class", "UIApplication"),
            ("bl", "_swift_getInitializedObjCClass"),
            ("adrp_ldr", 1, "sel", "sharedApplication"),
            ("bl", "_objc_msgSend"), ("mov_reg", 21, 0),
            ("mov_reg", 2, 19), ("mov_reg", 0, 21),
            ("adrp_ldr", 1, "sel", "openURL:"), ("bl", "_objc_msgSend")]), [])

    def test_register_past_a_messages_arguments(self):
        self.assertEqual(_ids(_nsurl(HOME) + [
            ("mov_reg", 2, 19), ("mov", 0, 0),
            ("adrp_ldr", 1, "sel", "sharedApplication"),
            ("bl", "_objc_msgSend")] + _send("openURL:")), [])

    def test_swift_url_destroyed_after_use(self):
        # x20 still holds the URL while a static method runs, which has no
        # self; then the value witness destroy(url, type)
        self.assertEqual(_ids(_swift_url(HOME) + _send("openURL:") + [
            ("bl", "_$sSa10FoundationE36_unconditionallyBridgeFromObjectiveCy"
                   "SayxGSo7NSArrayCSgFZ"),
            ("mov_reg", 0, 20), ("mov_reg", 1, 23), ("blr", 8)]), [])

    def test_swift_url_given_to_a_class_method(self):
        self.assertEqual(_ids(_swift_url(HOME) + _send("openURL:") + [
            ("mov_reg", 0, 20), ("mov", 1, 0), ("mov", 2, 0), ("blr", 8)]),
            ["NET-001"])

    def _opened(self, *methods):
        asm, opened = MachOAsm(), set()
        for i, code in enumerate(methods):
            asm.objc_class("Page%dVC" % i, {"go:": list(code) + [("ret",)]})
        ioscode.analyze(asm.build(), "Payload/Demo.app/Demo", BY_ID, "Demo",
                        opened)
        return opened

    def test_the_string_is_dropped_too(self):
        safari = _nsurl(HOME) + _send("openURL:")
        self.assertEqual(self._opened(safari), {HOME})
        # another function hands the text to code this check does not follow
        self.assertEqual(self._opened(safari, [
            ("adrp_add", 2, "cfstring", HOME), ("mov", 0, 0),
            ("adrp_ldr", 1, "sel", "loadPage:"), ("bl", "_objc_msgSend")]),
            set())


class AuthChecksTest(unittest.TestCase):
    EVAL = [("adrp_ldr", 1, "sel", "evaluatePolicy:localizedReason:reply:"),
            ("bl", "_objc_msgSend")]

    def test_biometry_not_bound_to_keychain(self):
        self.assertEqual(_ids(self.EVAL), ["ATH-003"])
        self.assertEqual(_ids(self.EVAL, imports=["_SecAccessControlCreateWithFlags"]), [])
        self.assertEqual(_ids(self.EVAL, cls="FBSDKLogin"), [])

    def test_trust_all_challenge_handler(self):
        sel = "URLSession:didReceiveChallenge:completionHandler:"
        code = [("adrp_ldr", 1, "sel", "credentialForTrust:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code, sel=sel), ["NET-004"])
        self.assertEqual(_ids(code + [("bl", "_SecTrustEvaluateWithError")], sel=sel), [])
        self.assertEqual(_ids(code, sel="other:"), [])

    def test_trust_checked_by_a_helper_message(self):
        sel = "URLSession:didReceiveChallenge:completionHandler:"
        code = [("adrp_ldr", 1, "sel", "checkServerTrust:"), ("bl", "_objc_msgSend"),
                ("adrp_ldr", 1, "sel", "credentialForTrust:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code, sel=sel), [])


class ReviewFixesTest(unittest.TestCase):
    def test_strong_protection_options_are_not_none(self):
        for opt in (0x30000000, 0x50000000):
            self.assertEqual(_ids([("mov", 3, opt),
                                   ("adrp_ldr", 1, "sel", "writeToFile:options:error:"),
                                   ("bl", "_objc_msgSend")]), [])

    def test_fmdb_is_a_library(self):
        self.assertFalse(ioscode.is_app_class("FMDatabase", "Demo"))
        self.assertEqual(_ids([("bl", "_sqlite3_open")], cls="FMDatabase"), [])

    def test_key_read_by_name_is_not_a_literal_key(self):
        load = [("adrp_add", 2, "cfstring", "encryptionKey"),
                ("adrp_ldr", 1, "sel", "dataForKey:"), ("bl", "_objc_msgSend"),
                ("mov_reg", 3, 0), ("bl", "_CCCrypt")]
        self.assertEqual(_ids(load), [])
        conv = [("adrp_add", 0, "cfstring", "abcdefghijklmnop"), ("mov", 2, 4),
                ("adrp_ldr", 1, "sel", "dataUsingEncoding:"), ("bl", "_objc_msgSend"),
                ("mov_reg", 3, 0), ("bl", "_CCCrypt")]
        self.assertEqual(_ids(conv), ["CRY-008"])

    def test_trust_any_certificate_options(self):
        self.assertEqual(_ids([("adrp_ldr", 1, "sel", "setAllowsAnyHTTPSCertificate:forHost:"),
                               ("bl", "_objc_msgSend")]), ["NET-004"])
        self.assertEqual(_ids([("adrp_ldr", 3, "got", "_kCFStreamSSLAllowsAnyRoot"),
                               ("bl", "_free")]), ["NET-004"])


def _without_function_starts(data):
    """The binary with its LC_FUNCTION_STARTS command renamed away."""
    import struct
    data = bytearray(data)
    off, ncmds = 32, struct.unpack_from("<I", data, 16)[0]
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, off)
        if cmd == 0x26:
            struct.pack_into("<I", data, off, 0x7F)
        off += size
    return bytes(data)


class DeferredMinorsTest(unittest.TestCase):
    def test_no_function_starts_means_not_analysed(self):
        asm = MachOAsm()
        asm.objc_class("LoginVC", {"save:": [("bl", "_CC_MD5"), ("ret",)]})
        data = asm.build()
        self.assertTrue(ioscode.analyze(data, "Demo", BY_ID, "Demo")[2])
        self.assertFalse(ioscode.analyze(_without_function_starts(data),
                                         "Demo", BY_ID, "Demo")[2])

    def test_closure_through_adrp_add_takes_its_creator_class(self):
        asm = MachOAsm()
        asm.function("_c", [("bl", "_CC_MD5"), ("ret",)], stripped=True)
        asm.objc_class("LoginVC", {"save:": [("adrp_add_fn", 0, "_c"),
                                             ("bl", "_dispatch_async"),
                                             ("ret",)]})
        names = [f.name for f in ioscode.functions(macho.parse(asm.build()))]
        self.assertTrue(any(n.startswith("LoginVC sub_") for n in names), names)

    def test_hardcoded_password_in_unattributed_function(self):
        asm = MachOAsm()
        asm.function("_derive", [("adrp_add", 1, "cstring", "s3cr3tPassw0rd"),
                                 ("mov", 5, 3), ("bl", "_CCKeyDerivationPBKDF"),
                                 ("ret",)], stripped=True)
        found = ioscode.analyze(asm.build(), "Payload/Demo.app/Demo", BY_ID,
                                "Demo")[0]
        self.assertEqual([f.rule.id for f in found], ["SEC-009"])

    def test_masked_password_is_not_a_password(self):
        asm = MachOAsm()
        asm.function("_sanitize", [("adrp_add", 2, "cfstring", "*****"),
                                   ("adrp_ldr", 1, "sel", "setPassword:"),
                                   ("bl", "_objc_msgSend"), ("ret",)],
                     stripped=True)
        self.assertEqual(ioscode.analyze(asm.build(), "Payload/Demo.app/Demo",
                                         BY_ID, "Demo")[0], [])


class LogLiteralTest(unittest.TestCase):
    def _log(self, text):
        from masa import ioschecks, iosflow
        v = iosflow.Val(None, frozenset([("str", text)]), None)
        site = iosflow.Site(0, "_$ss5print_9separator10terminatoryypd_S2StF",
                            False, (v,) + (iosflow.EMPTY,) * 7,
                            iosflow.EMPTY, frozenset())
        ctx = ioschecks.Ctx(True, frozenset(), frozenset(), None)
        return [f[0] for f in ioschecks.site_findings([site], ctx)]

    def test_error_message_naming_a_password_is_not_a_secret(self):
        self.assertEqual(self._log("Error reading password from keychain - "), [])

    def test_x20_is_not_logged_by_a_global_log_function(self):
        from masa import ioschecks, iosflow
        text = iosflow.Val(None, frozenset([("ret", "text")]), None)
        site = iosflow.Site(0, "_$ss5print_9separator10terminatoryypd_S2StF",
                            False, (iosflow.EMPTY,) * 8, text, frozenset())
        ctx = ioschecks.Ctx(True, frozenset(), frozenset(), None)
        self.assertEqual(list(ioschecks.site_findings([site], ctx)), [])

    def test_password_label_is_still_a_secret(self):
        self.assertEqual(self._log("password: "), ["LOG-001"])


class CondTargetTest(unittest.TestCase):
    def test_conditional_branch_targets(self):
        pc = 0x1000
        self.assertEqual(a64.cond_target(0xB4000040, pc), pc + 8)      # cbz x0, +8
        self.assertEqual(a64.cond_target(0xB5FFFFE0, pc), pc - 4)      # cbnz x0, -4
        self.assertEqual(a64.cond_target(0x54000061, pc), pc + 12)     # b.ne +12
        self.assertEqual(a64.cond_target(0x36000080, pc), pc + 16)     # tbz w0, #0, +16
        self.assertIsNone(a64.cond_target(0x14000002, pc))             # b
