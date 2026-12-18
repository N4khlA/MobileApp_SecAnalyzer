"""Value tracking inside arm64 functions (masa.iosflow) on binaries built by
samples.MachOAsm."""

import os
import random
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from masa import ioscode, iosflow, macho  # noqa: E402
from masa.samples import MachOAsm  # noqa: E402


def _fn(code, name="f", stripped=False, extra=None):
    asm = MachOAsm()
    for n, c in (extra or []):
        asm.function(n, c, stripped=True)
    asm.function(name, list(code) + [("ret",)], stripped=stripped)
    m = macho.parse(asm.build())
    return m, [f for f in ioscode.functions(m) if f.name == name][0]


def _site(code, callee, **kw):
    m, fn = _fn(code, **kw)
    sites, _ = iosflow.track(m, fn)
    return [s for s in sites if s.callee == callee][0]


class TrackTest(unittest.TestCase):
    def test_literal_and_constant_reach_arguments(self):
        s = _site([("adrp_add", 3, "cstring", "abcdefghijklmnop"),
                   ("adrp_ldr", 1, "got", "_kSecAttrAccessibleAlways"),
                   ("bl", "_CCCrypt")], "_CCCrypt")
        self.assertIn(("str", "abcdefghijklmnop"), s.args[3].labels)
        self.assertIn(("const", "_kSecAttrAccessibleAlways"), s.args[1].labels)

    def test_immediates_are_exact(self):
        s = _site([("mov", 1, 1), ("mov", 2, 0x10000003), ("bl", "_CCCrypt")],
                  "_CCCrypt")
        self.assertEqual((s.args[1].exact, s.args[2].exact), (1, 0x10000003))

    def test_objc_message_selector_from_x1(self):
        s = _site([("adrp_ldr", 1, "sel", "setString:"),
                   ("bl", "_objc_msgSend")], "setString:")
        self.assertTrue(s.objc)

    def test_objc_stub_selector(self):
        self.assertTrue(_site([("bl_objc", "loadHTMLString:baseURL:")],
                              "loadHTMLString:baseURL:").objc)

    def test_result_carries_argument_labels_through_calls(self):
        s = _site([("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
                   ("bl", "_$sSS10FoundationE36_unconditionallyBridgeFromObjectiveCySSSo8NSStringCSgFZ"),
                   ("mov_reg", 2, 0),
                   ("adrp_ldr", 1, "sel", "loadHTMLString:baseURL:"),
                   ("bl", "_objc_msgSend")], "loadHTMLString:baseURL:")
        self.assertIn(("ret", "text"), s.args[2].labels)

    def test_callee_saved_survive_calls_and_scratch_does_not(self):
        s = _site([("adrp_add", 19, "cstring", "keep"),
                   ("adrp_add", 9, "cstring", "lose"),
                   ("bl", "_free"), ("mov_reg", 0, 19), ("mov_reg", 2, 9),
                   ("bl", "_puts")], "_puts")
        self.assertIn(("str", "keep"), s.args[0].labels)
        self.assertEqual(s.args[2].labels, frozenset())

    def test_frame_slots(self):
        s = _site([("stp", 29, 30, 31, -16),
                   ("adrp_add", 0, "cstring", "pw"),
                   ("str", 0, 31, 8), ("bl", "_free"), ("ldr", 2, 31, 8),
                   ("bl", "_puts")], "_puts")
        self.assertIn(("str", "pw"), s.args[2].labels)

    def test_stack_varargs(self):
        s = _site([("adrp_add", 9, "cstring", "hunter2"), ("str", 9, 31, 0),
                   ("adrp_add", 0, "cfstring", "pw %@"), ("bl", "_NSLog")],
                  "_NSLog")
        self.assertIn(("str", "hunter2"), s.stack)

    def test_stack_reaches_only_variadic_calls(self):
        # a debug build keeps locals at [sp, #n]: not arguments of every call
        m, fn = _fn([("adrp_add", 9, "cstring", "hunter2"), ("str", 9, 31, 0),
                     ("bl", "_strlen"), ("mov_reg", 2, 0), ("bl", "_puts")])
        sites, _ = iosflow.track(m, fn)
        strlen, puts = sites[0], sites[1]
        self.assertEqual(strlen.stack, frozenset())
        self.assertNotIn(("str", "hunter2"), puts.args[2].labels)

    def test_frame_base_copied_from_sp_keeps_slots_apart(self):
        # -Onone: `mov x19, sp`, then locals at [x19, #n]
        s = _site([("mov_reg", 19, 31),
                   ("adrp_add", 9, "cstring", "k3yk3y"), ("str", 9, 19, 8),
                   ("adrp_add", 10, "cstring", "other"), ("str", 10, 19, 16),
                   ("ldr", 3, 19, 8), ("bl", "_CCCrypt")], "_CCCrypt")
        self.assertEqual(s.args[3].labels, frozenset({("str", "k3yk3y")}))

    def test_setter_labels_the_receiver_object(self):
        s = _site([("adrp_ldr", 0, "class", "NSMutableDictionary"),
                   ("bl", "_objc_alloc_init"), ("mov_reg", 19, 0),
                   ("adrp_add", 2, "cfstring", "password"),
                   ("adrp_ldr", 1, "sel", "setValue:forKey:"),
                   ("bl", "_objc_msgSend"), ("mov_reg", 0, 19),
                   ("adrp_ldr", 1, "sel", "writeToFile:atomically:"),
                   ("bl", "_objc_msgSend")], "writeToFile:atomically:")
        self.assertIn(("str", "password"), s.args[0].labels)

    def test_store_through_object_and_load_back(self):
        s = _site([("bl", "_malloc"), ("mov_reg", 19, 0),
                   ("adrp_add", 9, "cstring", "secret"), ("str", 9, 19, 16),
                   ("mov_reg", 0, 19), ("bl", "_puts")], "_puts")
        self.assertIn(("str", "secret"), s.args[0].labels)

    def test_32bit_moves_build_swift_small_strings(self):
        m, fn = _fn([("bl", "_x")])
        # mov w0, #0x494e ; movk w0, #0x4e, lsl #16 (built by hand: "NIN")
        words = [0x528929C0, 0x72A009C0]
        p = iosflow._Pass(m, fn, frozenset(), ())
        p.run(words)
        self.assertEqual(p.get(0).exact, 0x4E494E)

    def test_retain_returns_the_same_object(self):
        s = _site([("adrp_ldr", 0, "class", "NSMutableDictionary"),
                   ("bl", "_objc_alloc_init"), ("mov_reg", 20, 0),
                   ("bl", "_objc_retain"), ("mov_reg", 19, 0),
                   ("mov_reg", 0, 20), ("adrp_add", 2, "cfstring", "password"),
                   ("adrp_ldr", 1, "sel", "setValue:forKey:"),
                   ("bl", "_objc_msgSend"), ("mov_reg", 0, 19),
                   ("adrp_ldr", 1, "sel", "writeToFile:atomically:"),
                   ("bl", "_objc_msgSend")], "writeToFile:atomically:")
        self.assertIn(("str", "password"), s.args[0].labels)

    def test_cap_keeps_strings_and_input_first(self):
        many = frozenset(("ret", "_f%03d" % i) for i in range(100))
        kept = iosflow._cap(many | {("str", "pw"), ("ret", "text")})
        self.assertEqual(len(kept), 64)
        self.assertIn(("str", "pw"), kept)
        self.assertIn(("ret", "text"), kept)

    def test_c_function_results_do_not_pass_on_their_names(self):
        s = _site([("bl", "_objc_retain"), ("bl", "_swift_bridge"),
                   ("mov_reg", 1, 0), ("bl", "_puts")], "_puts")
        self.assertNotIn(("ret", "_objc_retain"), s.args[1].labels)
        self.assertIn(("ret", "_swift_bridge"), s.args[1].labels)

    def test_closure_creation_is_reported(self):
        m, fn = _fn([("adrp_add", 19, "cstring", "k"), ("adr", 0, "_c"),
                     ("bl", "_dispatch_async")], extra=[("_c", [("ret",)])])
        _sites, closures = iosflow.track(m, fn)
        self.assertEqual(len(closures), 1)
        self.assertIn(("str", "k"), closures[0][1])

    def test_random_words_finish_fast_and_do_not_raise(self):  # Review Focus 1, 2
        asm = MachOAsm()
        asm.function("big", [("mov_reg", 1, 2)] * 100000 + [("ret",)])
        data = bytearray(asm.build())
        sec = macho.parse(bytes(data)).sections["__TEXT,__text"]
        rnd = random.Random(3)
        data[sec.offset:sec.offset + sec.size] = rnd.randbytes(sec.size)
        m = macho.parse(bytes(data))
        t = time.monotonic()
        for f in ioscode.functions(m):
            iosflow.track(m, f)
        self.assertLess(time.monotonic() - t, 10)


class SwiftTest(unittest.TestCase):
    def test_small_string(self):
        self.assertEqual(iosflow.swift_small(0x4E4950, 0xE3 << 56), "PIN")
        self.assertEqual(iosflow.swift_small(
            int.from_bytes(b"53cr3tP\0", "little"), 0xE7 << 56), "53cr3tP")
        self.assertIsNone(iosflow.swift_small(0x4E4950, 0xE2 << 56))   # Review Focus 3
        self.assertIsNone(iosflow.swift_small(0xFF, 0xE1 << 56))       # not ASCII
        self.assertIsNone(iosflow.swift_small(0x4E4950, 0x13 << 56))   # not small

    def test_small_and_large_literals_reach_calls(self):
        bridge = "_$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF"
        s = _site([("swift_str", 0, "PIN"), ("bl", bridge)], bridge)
        self.assertIn(("str", "PIN"), s.args[0].labels)
        url = "_$s10Foundation3URLV6stringACSgSSh_tcfC"
        s = _site([("swift_str", 0, "http://localhost:8080/igoat/token?username="),
                   ("bl", url)], url)
        self.assertIn(("str", "http://localhost:8080/igoat/token?username="),
                      s.args[1].labels)
        s = _site([("mov", 1, (1 << 63) | 0x1234), ("bl", "_puts")], "_puts")
        self.assertEqual(s.args[1].labels, frozenset())       # Review Focus 3

    def test_input_from_text(self):
        s = _site([("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
                   ("mov_reg", 1, 0), ("bl", "_sqlite3_prepare_v2")],
                  "_sqlite3_prepare_v2")
        self.assertTrue(iosflow.is_input(s.args[1].labels))


class FlowTest(unittest.TestCase):
    def _flow(self, cls_methods, extra):
        asm = MachOAsm()
        for n, c in extra:
            asm.function(n, c, stripped=True)
        asm.objc_class("AppDelegate", cls_methods)
        m = macho.parse(asm.build())
        fns = ioscode.functions(m)
        return m, fns, iosflow.flow(m, fns, {f.start for f in fns})

    def _sites(self, sites, callee):
        return [s for v in sites.values() for s in v if s.callee == callee]

    def test_open_url_parameter_is_input(self):
        m, fns, sites = self._flow({"application:openURL:options:": [
            ("adrp_ldr", 1, "sel", "loadRequest:"),
            ("bl", "_objc_msgSend"), ("ret",)]}, [])
        s = self._sites(sites, "loadRequest:")[0]
        self.assertTrue(iosflow.is_input(s.args[2].labels))

    def test_closure_inherits_creator_labels(self):
        m, fns, sites = self._flow({"save": [
            ("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
            ("mov_reg", 20, 0), ("adr", 0, "_c"), ("bl", "_dispatch_async"),
            ("ret",)]},
            [("_c", [("mov_reg", 0, 20), ("bl", "_NSLog"), ("ret",)])])
        self.assertTrue(any(iosflow.is_input(s.args[0].labels)
                            for s in self._sites(sites, "_NSLog")))

    def test_closure_cycle_terminates(self):  # Review Focus 1
        m, fns, sites = self._flow(
            {"go": [("adr", 0, "_a"), ("bl", "_x"), ("ret",)]},
            [("_a", [("adr", 0, "_b"), ("bl", "_x"), ("ret",)]),
             ("_b", [("adr", 0, "_a"), ("bl", "_x"), ("ret",)])])
        self.assertTrue(sites)



class PrecisionTest(unittest.TestCase):
    _sites = FlowTest._sites

    def _flow(self, cls_methods, extra, named=()):
        asm = MachOAsm()
        for n, c in extra:
            asm.function(n, c, stripped=n not in named)
        asm.objc_class("AppDelegate", cls_methods)
        m = macho.parse(asm.build())
        fns = ioscode.functions(m)
        found = [(f, ioscode.refs(m, f)) for f in fns]
        return m, fns, iosflow.flow(m, fns, {f.start for f in fns},
                                    ioscode._derived(m, found))

    def test_closure_does_not_inherit_frame_slots(self):
        # the creator keeps input in a stack slot only; the closure gets
        # what registers hold (captures, the context), not the whole frame
        m, fns, sites = self._flow({"save": [
            ("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
            ("str", 0, 31, 8), ("mov", 0, 0), ("mov", 1, 0), ("adr", 0, "_c"),
            ("bl", "_dispatch_async"), ("ret",)]},
            [("_c", [("mov_reg", 0, 20), ("bl", "_NSLog"), ("ret",)])])
        self.assertFalse(any(iosflow.is_input(s.args[0].labels)
                             for s in self._sites(sites, "_NSLog")))

    _SWIFT_CLOSURE = "_$s3App2VCC4sendyyFyycfU_"      # App.VC.send, closure
    _BLOCK = "___10-[VC send]_block_invoke"

    def _closure_sees(self, target, body):
        # the creator holds input in x0 and x1 and hands `target` on
        m, fns, sites = self._flow({"save": [
            ("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
            ("adr", 2, target), ("bl", "_dispatch_async"), ("ret",)]},
            [(target, body + [("bl", "_NSLog"), ("ret",)])], named=(target,))
        return any(iosflow.is_input(s.args[0].labels)
                   for s in self._sites(sites, "_NSLog"))

    def test_swift_closure_parameters_are_not_captures(self):
        # URLSession's completion closure: x0-x2 are data, response, error
        self.assertFalse(self._closure_sees(self._SWIFT_CLOSURE, []))

    def test_swift_closure_reads_captures_from_its_context(self):
        self.assertTrue(self._closure_sees(
            self._SWIFT_CLOSURE, [("mov_reg", 9, 20), ("ldr", 0, 9, 16)]))

    def test_block_parameters_are_not_captures(self):
        self.assertFalse(self._closure_sees(self._BLOCK, [("mov_reg", 0, 1)]))

    def test_block_reads_captures_from_the_block(self):
        self.assertTrue(self._closure_sees(self._BLOCK, [("ldr", 0, 0, 32)]))

    def test_unnamed_closure_keeps_every_register(self):
        self.assertTrue(self._closure_sees("_c", [("mov_reg", 0, 1)]))

    def test_key_derivation_helper_returns_derived_data(self):
        # pbkdf2(password:) hands the bytes to a closure that jumps to the
        # body calling CCKeyDerivationPBKDF; its result is not the input
        m, fns, sites = self._flow({"go": [
            ("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
            ("call", "_pbkdf2"), ("bl", "_NSLog"), ("ret",)]},
            [("_body", [("bl", "_CCKeyDerivationPBKDF"), ("ret",)]),
             ("_thunk", [("b", "_body")]),
             ("_pbkdf2", [("adr", 0, "_thunk"), ("bl", "_withUnsafeBytes"),
                          ("ret",)])])
        s = self._sites(sites, "_NSLog")[0]
        self.assertFalse(iosflow.is_input(s.args[0].labels))

    def test_key_derivation_through_a_closure_that_calls(self):
        # DVIA: pbkdf2 -> closure thunk --bl--> inner -> closure -> KDF
        m, fns, sites = self._flow({"go": [
            ("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
            ("call", "_pbkdf2"), ("bl", "_NSLog"), ("ret",)]},
            [("_body", [("bl", "_CCKeyDerivationPBKDF"), ("ret",)]),
             ("_inner", [("adr", 0, "_body"), ("bl", "_withUnsafeBytes"),
                         ("ret",)]),
             ("_thunk", [("call", "_inner"), ("ret",)]),
             ("_pbkdf2", [("adr", 0, "_thunk"), ("bl", "_withUnsafeBytes"),
                          ("ret",)])])
        s = self._sites(sites, "_NSLog")[0]
        self.assertFalse(iosflow.is_input(s.args[0].labels))

    def test_c_call_result_ignores_x20(self):
        # x20 is Swift's self or context; swift_allocObject never reads it
        s = _site([("adrp_add", 20, "cstring", "input"),
                   ("bl", "_swift_allocObject"), ("bl", "_puts")], "_puts")
        self.assertNotIn(("str", "input"), s.args[0].labels)

    def test_swift_call_result_keeps_x20(self):
        s = _site([("adrp_add", 20, "cstring", "input"),
                   ("bl", "_$s3App4UserC4nameSSvg"), ("bl", "_puts")], "_puts")
        self.assertIn(("str", "input"), s.args[0].labels)

    def test_closure_context_is_not_read_by_a_swift_call(self):
        # DVIA's URLSession completion closure keeps its creator's context in
        # x20 without reading it; a Swift helper it calls does not see it
        m, fn = _fn([("bl", "_$s3App4JSONV5parseSSyF"), ("bl", "_puts")])
        sites, _ = iosflow.track(m, fn, frozenset([("ret", "text")]), (20,))
        s = [x for x in sites if x.callee == "_puts"][0]
        self.assertFalse(iosflow.is_input(s.args[0].labels))

    def test_closure_context_read_explicitly_is_tracked(self):
        m, fn = _fn([("mov_reg", 9, 20), ("ldr", 0, 9, 16), ("bl", "_puts")])
        sites, _ = iosflow.track(m, fn, frozenset([("ret", "text")]), (20,))
        s = [x for x in sites if x.callee == "_puts"][0]
        self.assertTrue(iosflow.is_input(s.args[0].labels))

    def test_type_metadata_accessor_result_is_not_data(self):
        s = _site([("adrp_add", 20, "cstring", "input"),
                   ("adrp_add", 5, "cstring", "input"),
                   ("bl", "_$ss23_ContiguousArrayStorageCMa"), ("bl", "_puts")],
                  "_puts")
        self.assertNotIn(("str", "input"), s.args[0].labels)

    def test_plain_helper_still_passes_input_on(self):
        m, fns, sites = self._flow({"go": [
            ("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
            ("call", "_trim"), ("bl", "_NSLog"), ("ret",)]},
            [("_trim", [("bl", "_strlen"), ("ret",)])])
        s = self._sites(sites, "_NSLog")[0]
        self.assertTrue(iosflow.is_input(s.args[0].labels))


_BYTES = "_$s10Foundation4DataV15withUnsafeBytesyxxSPyq_GKXEKr0_lF"


class ContextTest(PrecisionTest):
    """A Swift closure's context, built on the creator's stack, is read per
    field: (fn, ctx) is stored as a pair and the closure loads [x20+k]
    (iGoat's CCCrypt helper nests four such closures)."""

    def _arg(self, sites, callee, n):
        """What argument n holds at any of callee's sites (each function is
        also tracked on its own, with nothing given)."""
        return frozenset().union(*(s.args[n].labels
                                   for s in self._sites(sites, callee)))

    def _creator(self, extra=()):
        return [("adrp_add", 19, "cstring", "the key"),
                ("adrp_add", 21, "cstring", "the text"),
                ("str", 19, 31, 48), ("str", 21, 31, 56),   # fields +16, +24
                ("word", 0x910083E9),                      # add x9, sp, #32
                ("adr", 8, "_c"), ("stp", 8, 9, 31, 16)] + list(extra) + [
                ("bl", "_dispatch_sync"), ("ret",)]

    def test_closure_reads_the_field_it_loads(self):
        m, fns, sites = self._flow({"go": self._creator()}, [
            ("_c", [("ldr", 0, 20, 16), ("bl", "_puts"), ("ret",)])])
        held = self._arg(sites, "_puts", 0)
        self.assertIn(("str", "the key"), held)
        self.assertNotIn(("str", "the text"), held)

    def test_field_never_stored_is_empty(self):
        m, fns, sites = self._flow({"go": self._creator()}, [
            ("_c", [("ldr", 3, 20, 40), ("bl", "_CCCrypt"), ("ret",)])])
        self.assertEqual(self._arg(sites, "_CCCrypt", 3), frozenset())

    def test_closure_parameters_are_not_captures(self):
        m, fns, sites = self._flow({"go": self._creator()}, [
            ("_c", [("mov_reg", 3, 1), ("bl", "_CCCrypt"), ("ret",)])])
        self.assertEqual(self._arg(sites, "_CCCrypt", 3), frozenset())

    def test_with_unsafe_bytes_hands_the_receiver_to_the_closure(self):
        m, fns, sites = self._flow({"go": [
            ("adrp_add", 2, "cstring", "abcdefghijklmnop"),
            ("adrp_add", 22, "cstring", "the text"), ("str", 22, 31, 48),
            ("word", 0x910083E1),                          # add x1, sp, #32
            ("adr", 0, "_c"), ("bl", _BYTES), ("ret",)]}, [
            ("_c", [("mov_reg", 3, 0), ("ldr", 5, 20, 16),
                    ("bl", "_CCCrypt"), ("ret",)])])
        key, iv = self._arg(sites, "_CCCrypt", 3), self._arg(sites, "_CCCrypt", 5)
        self.assertIn(("str", "abcdefghijklmnop"), key)
        self.assertNotIn(("str", "the text"), key)
        self.assertIn(("str", "the text"), iv)

    def test_unlinked_closure_keeps_its_creator_registers(self):
        m, fns, sites = self._flow({"go": [
            ("adrp_add", 19, "cstring", "the key"), ("mov_reg", 20, 19),
            ("adr", 0, "_c"), ("bl", "_dispatch_async"), ("ret",)]}, [
            ("_c", [("ldr", 0, 20, 16), ("bl", "_puts"), ("ret",)])])
        self.assertIn(("str", "the key"), self._arg(sites, "_puts", 0))


class HelperArgsTest(PrecisionTest):
    """Literals a caller passes reach the sinks of the helper it calls."""
    _arg = ContextTest._arg

    def test_literal_key_reaches_a_helper_sink(self):
        m, fns, sites = self._flow({"go": [
            ("adrp_add", 3, "cstring", "abcdefghijklmnop"),
            ("call", "_crypt"), ("ret",)]}, [
            ("_crypt", [("mov_reg", 19, 3), ("bl", "_strlen"),
                        ("mov_reg", 3, 19), ("bl", "_CCCrypt"), ("ret",)])])
        self.assertIn(("str", "abcdefghijklmnop"), self._arg(sites, "_CCCrypt", 3))

    def test_literal_reaches_only_the_parameter_it_is_given(self):
        m, fns, sites = self._flow({"go": [
            ("adrp_add", 3, "cstring", "abcdefghijklmnop"),
            ("call", "_crypt"), ("ret",)]}, [
            ("_crypt", [("mov_reg", 5, 2), ("bl", "_CCCrypt"), ("ret",)])])
        self.assertNotIn(("str", "abcdefghijklmnop"), self._arg(sites, "_CCCrypt", 5))


class IvarTest(unittest.TestCase):
    """A literal one method stores into an instance variable reaches the
    methods that read it (iGoat's init sets self.key = "myencrytionkey";
    the method that encrypts reads self.key)."""
    _arg = ContextTest._arg
    _sites = FlowTest._sites

    def _flow(self, methods, ivars=("key", "note")):
        asm = MachOAsm()
        asm.objc_class("VC", methods, ivars=ivars)
        m = macho.parse(asm.build())
        fns = ioscode.functions(m)
        return m, iosflow.flow(m, fns, {f.start for f in fns})

    _STORE = [("swift_str", 9, "myencrytionkey"),
              ("adrp_ldr", 8, "ivar", "VC.key"),
              ("word", 0x8B080008),                 # add x8, x0, x8
              ("stp", 9, 10, 8, 0), ("ret",)]

    def _read(self, ivar="VC.key"):
        return [("adrp_ldr", 8, "ivar", ivar),
                ("word", 0x8B080268),               # add x8, x19, x8
                ("ldp", 0, 1, 8, 0), ("bl", "_puts"), ("ret",)]

    def test_offset_variables_are_named(self):
        asm = MachOAsm()
        asm.objc_class("VC", {"go": [("ret",)]}, ivars=["key", "note"])
        m = macho.parse(asm.build())
        self.assertEqual(sorted(m.ivars.values()), ["VC.key", "VC.note"])

    def test_literal_stored_in_init_reaches_a_reader(self):
        m, sites = self._flow({"init": self._STORE, "go": self._read()})
        self.assertIn(("str", "myencrytionkey"), self._arg(sites, "_puts", 0))

    def test_other_ivar_holds_nothing(self):
        m, sites = self._flow({"init": self._STORE,
                               "go": self._read("VC.note")})
        self.assertEqual(self._arg(sites, "_puts", 0), frozenset())

    def test_input_stored_in_an_ivar_is_not_carried(self):
        m, sites = self._flow({
            "save": [("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
                     ("mov_reg", 9, 0), ("adrp_ldr", 8, "ivar", "VC.key"),
                     ("word", 0x8B080268),          # add x8, x19, x8
                     ("str", 9, 8, 0), ("ret",)],
            "go": self._read()})
        self.assertFalse(iosflow.is_input(self._arg(sites, "_puts", 0)))


_INT_INIT = "_$sSUss17FixedWidthIntegerRzrlEyxqd__cSzRd__lufC"


class IntWidthTest(unittest.TestCase):
    """DVIA's pbkdf2 converts kCCPRFHmacAlgSHA1 with UInt32(_:) and keeps it
    in 32-bit locals before CCKeyDerivationPBKDF reads it in w5."""

    def test_32bit_slot_keeps_the_low_word(self):
        s = _site([("mov", 8, 0x100000001),
                   ("str", 8, 31, 16),
                   ("word", 0xB94013E5),               # ldr w5, [sp, #16]
                   ("word", 0xB90023E5),               # str w5, [sp, #32]
                   ("word", 0xB94023E5),               # ldr w5, [sp, #32]
                   ("bl", "_CCKeyDerivationPBKDF")], "_CCKeyDerivationPBKDF")
        self.assertEqual(s.args[5].exact, 1)

    def test_integer_conversion_by_address_keeps_the_value(self):
        s = _site([("word", 0x910043FD),               # add x29, sp, #16
                   ("word", 0x52800028),               # mov w8, #1
                   ("word", 0xF81803A8),               # stur x8, [x29, #-128]
                   ("word", 0xD10203A0),               # sub x0, x29, #128
                   ("word", 0xD101D3A8),               # sub x8, x29, #116
                   ("bl", _INT_INIT),
                   ("word", 0xB858C3A8),               # ldur w8, [x29, #-116]
                   ("word", 0xB81343A8),               # stur w8, [x29, #-204]
                   ("word", 0xB85343A5),               # ldur w5, [x29, #-204]
                   ("bl", "_CCKeyDerivationPBKDF")], "_CCKeyDerivationPBKDF")
        self.assertEqual(s.args[5].exact, 1)


class ReturnTest(PrecisionTest):
    """An app function's result carries the literals it returns (iGoat
    builds its token URL in a helper and calls URL(string:) on the result)."""

    def test_helper_returns_its_literal(self):
        m, fns, sites = self._flow({"go": [
            ("call", "_url"), ("bl", "_NSURLWithString"), ("ret",)]},
            [("_url", [("adrp_add", 0, "cstring", "http://x.test/token?u="),
                       ("ret",)])])
        s = self._sites(sites, "_NSURLWithString")[0]
        self.assertIn(("str", "http://x.test/token?u="), s.args[0].labels)

    def test_helper_input_is_not_returned(self):
        # only literals come back: what a helper reads itself is its own
        m, fns, sites = self._flow({"go": [
            ("call", "_read"), ("bl", "_NSLog"), ("ret",)]},
            [("_read", [("adrp_ldr", 1, "sel", "text"),
                        ("bl", "_objc_msgSend"), ("ret",)])])
        s = self._sites(sites, "_NSLog")[0]
        self.assertFalse(iosflow.is_input(s.args[0].labels))

    def test_literal_only_passed_through_is_not_returned(self):
        # a literal the helper hands to a call and drops stays behind
        m, fns, sites = self._flow({"go": [
            ("call", "_log"), ("bl", "_NSLog"), ("ret",)]},
            [("_log", [("adrp_add", 0, "cstring", "password reset"),
                       ("bl", "_puts"), ("mov", 0, 0), ("ret",)])])
        s = self._sites(sites, "_NSLog")[0]
        self.assertNotIn(("str", "password reset"), s.args[0].labels)


if __name__ == "__main__":
    unittest.main()


class DeferredMinorsTest(unittest.TestCase):
    def test_address_32_bytes_before_a_string_is_not_a_literal(self):
        s = _site([("adrp_add", 0, "cstring-0x20", "x" * 40), ("bl", "_puts")],
                  "_puts")
        self.assertEqual(s.args[0].labels, frozenset())

    def test_small_string_with_nul_inside_is_rejected(self):
        self.assertIsNone(iosflow.swift_small(
            int.from_bytes(b"hel\0\0", "little"), 0xE5 << 56))

    def test_object_stores_stay_linear_when_sp_drifts(self):
        block = [("bl", "_objc_msgSend"), ("str", 0, 31, 0),
                 ("adrp_add", 1, "cstring", "k"), ("str", 1, 0, 8),
                 ("word", 0x910043FF)]                 # add sp, sp, #16
        m, fn = _fn(block * 12000)
        t = time.monotonic()
        iosflow.track(m, fn)
        self.assertLess(time.monotonic() - t, 4)

    def test_closure_through_adrp_add(self):
        m, fn = _fn([("adrp_add", 19, "cstring", "k"), ("adrp_add_fn", 0, "_c"),
                     ("bl", "_dispatch_async")], extra=[("_c", [("ret",)])])
        _sites, closures = iosflow.track(m, fn)
        self.assertEqual(len(closures), 1)
        self.assertIn(("str", "k"), closures[0][1])

    def test_frame_base_from_add_with_lsl_12(self):
        s = _site([("adrp_add", 1, "cstring", "k"),
                   ("word", 0x914007F3),               # add x19, sp, #1, lsl #12
                   ("str", 1, 19, 0), ("ldr", 2, 31, 4096), ("bl", "_puts")],
                  "_puts")
        self.assertIn(("str", "k"), s.args[2].labels)


def _b(n):          # b to n words ahead
    return ("word", 0x14000000 | n)


def _cbz(reg, n):   # cbz xreg to n words ahead
    return ("word", 0xB4000000 | n << 5 | reg)


_WRITE = "_$sSS5write2toyxz_ts16TextOutputStreamRzlF"


class BranchJoinTest(unittest.TestCase):
    def test_value_from_a_branch_survives_the_other_path(self):
        # x19 holds input on the path that jumps; the path that falls
        # through clears it (Swift's "field is empty" branch)
        s = _site([("adrp_add", 19, "cstring", "input"), _cbz(0, 2),
                   ("mov", 19, 0), ("mov_reg", 0, 19), ("bl", "_puts")],
                  "_puts")
        self.assertIn(("str", "input"), s.args[0].labels)

    def test_frame_slot_from_a_branch_survives_the_other_path(self):
        # -Onone keeps values in slots; both paths store before the join
        s = _site([("adrp_add", 8, "cstring", "input"), ("str", 8, 31, 16),
                   _cbz(0, 3), ("mov", 9, 0), ("str", 9, 31, 16),
                   ("ldr", 2, 31, 16), ("bl", "_puts")], "_puts")
        self.assertIn(("str", "input"), s.args[2].labels)

    def test_code_after_a_jump_starts_from_its_branch(self):
        # the code after "b" is reached only from the cbz, before x2 was set
        s = _site([_cbz(0, 4), ("adrp_add", 2, "cstring", "stale"), _b(2),
                   ("bl", "_puts")], "_puts")
        self.assertEqual(s.args[2].labels, frozenset())

    def test_selector_comes_from_the_path_walked(self):
        s = _site([("adrp_ldr", 1, "sel", "aaa"), _cbz(0, 3),
                   ("adrp_ldr", 1, "sel", "zzz"), ("bl", "_objc_msgSend")],
                  "zzz")
        self.assertTrue(s.objc)

    def test_backward_branch_does_not_loop(self):
        m, fn = _fn([("bl", "_puts"), ("word", 0xB5FFFFE0)])  # cbnz x0, -1
        t = time.monotonic()
        iosflow.track(m, fn)
        self.assertLess(time.monotonic() - t, 1)


class LocalWriteTest(unittest.TestCase):
    def test_call_writes_a_local_it_is_given_by_sp(self):
        # String interpolation: write(to: &buffer) with the buffer on the stack
        s = _site([("adrp_add", 1, "cstring", "SELECT * FROM t WHERE a='"),
                   ("word", 0x910043E2),               # add x2, sp, #16
                   ("bl", _WRITE), ("ldr", 0, 31, 16),
                   ("bl", "_sqlite3_prepare_v2")], "_sqlite3_prepare_v2")
        self.assertIn(("str", "SELECT * FROM t WHERE a='"), s.args[0].labels)

    def test_call_reads_a_local_it_is_given(self):
        # appendInterpolation(_:) takes the value by address (x0) and
        # appends it to the buffer whose address is in x20
        s = _site([("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
                   ("str", 0, 31, 32), ("mov", 1, 0),
                   ("word", 0x910083E0),               # add x0, sp, #32
                   ("word", 0x910043F4),               # add x20, sp, #16
                   ("bl", "_$ss26DefaultStringInterpolationV06appendC0yyxs06"
                          "CustomB11ConvertibleRzs20TextOutputStreamableRzlF"),
                   ("ldr", 2, 31, 16), ("bl", "_puts")], "_puts")
        self.assertIn(("ret", "text"), s.args[2].labels)

    def test_local_address_survives_a_register_copy(self):
        # -Onone: sub x9, x29, #k; mov x20, x9; then x20 is the buffer
        s = _site([("adrp_add", 1, "cstring", "SELECT * FROM t WHERE a='"),
                   ("word", 0x910043E9),               # add x9, sp, #16
                   ("mov_reg", 20, 9), ("mov", 9, 0),
                   ("bl", _WRITE), ("ldr", 0, 31, 16),
                   ("bl", "_sqlite3_prepare_v2")], "_sqlite3_prepare_v2")
        self.assertIn(("str", "SELECT * FROM t WHERE a='"), s.args[0].labels)

    def test_local_address_survives_a_spill(self):
        # -Onone spills the buffer's address and reloads it before each call
        s = _site([("adrp_add", 1, "cstring", "SELECT * FROM t WHERE a='"),
                   ("word", 0x910043E9),               # add x9, sp, #16
                   ("str", 9, 31, 48), ("mov", 9, 0), ("ldr", 20, 31, 48),
                   ("bl", _WRITE), ("ldr", 0, 31, 16),
                   ("bl", "_sqlite3_prepare_v2")], "_sqlite3_prepare_v2")
        self.assertIn(("str", "SELECT * FROM t WHERE a='"), s.args[0].labels)

    def test_call_writes_a_local_it_is_given_by_fp(self):
        s = _site([("word", 0x910003FD),               # mov x29, sp
                   ("word", 0xD10083FF),               # sub sp, sp, #32
                   ("adrp_add", 1, "cstring", "SELECT * FROM t WHERE a='"),
                   ("word", 0xD10043A2),               # sub x2, x29, #16
                   ("bl", _WRITE),
                   ("word", 0xF85F03A0),               # ldur x0, [x29, #-16]
                   ("bl", "_sqlite3_prepare_v2")], "_sqlite3_prepare_v2")
        self.assertIn(("str", "SELECT * FROM t WHERE a='"), s.args[0].labels)

