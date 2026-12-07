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


if __name__ == "__main__":
    unittest.main()
