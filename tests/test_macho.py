"""Mach-O structure reading (masa.macho) on binaries built by samples.MachOAsm."""

import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from masa import macho  # noqa: E402
from masa.samples import MachOAsm  # noqa: E402


class MachOTest(unittest.TestCase):
    def test_imports_selectors_classes_and_methods(self):
        asm = MachOAsm()
        asm.objc_class("LoginVC", {"login:": [
            ("bl", "_CC_MD5"), ("adrp_ldr", 1, "sel", "setString:"), ("ret",)]})
        asm.function("_helper", [
            ("adrp_ldr", 0, "got", "_kSecAttrAccessibleAlways"), ("ret",)])
        m = macho.parse(asm.build())
        self.assertIn("_CC_MD5", m.stubs.values())
        self.assertIn("_kSecAttrAccessibleAlways", m.got.values())
        self.assertIn("setString:", m.selrefs.values())
        cls = {c.name: c for c in m.classes}["LoginVC"]
        self.assertEqual([(s, cm) for s, _imp, cm in cls.methods],
                         [("login:", False)])
        self.assertIn(cls.methods[0][1], m.function_starts)
        self.assertEqual(m.symbols[min(a for a, n in m.symbols.items()
                                       if n == "_helper")], "_helper")

    def test_class_methods_imported_classes_and_strings(self):
        asm = MachOAsm()
        asm.objc_class("Util", {}, class_methods={"shared": [
            ("adrp_ldr", 0, "class", "UIWebView"),
            ("adrp_add", 1, "cfstring", "secret"),
            ("adrp_add", 2, "cstring", "plain"), ("bl_objc", "loadHTMLString:baseURL:"),
            ("ret",)]})
        m = macho.parse(asm.build())
        cls = {c.name: c for c in m.classes}["Util"]
        self.assertEqual([(s, cm) for s, _imp, cm in cls.methods],
                         [("shared", True)])
        self.assertIn("UIWebView", m.classrefs.values())
        self.assertIn("secret", m.cfstrings.values())
        self.assertIn("loadHTMLString:baseURL:", m.objc_stubs.values())

    def test_fat_binary_uses_the_arm64_slice(self):  # Review Focus 1
        asm = MachOAsm()
        asm.function("_f", [("bl", "_CC_SHA1"), ("ret",)])
        m = macho.parse(asm.build(fat_with_armv7=True))
        self.assertIsNotNone(m)
        self.assertIn("_CC_SHA1", m.stubs.values())

    def test_chained_pointer_decodes(self):  # Review Focus 2
        asm = MachOAsm()
        asm.function("_f", [("adrp_ldr", 1, "sel", "viewDidLoad"), ("ret",)])
        asm.objc_class("VC", {"viewDidLoad": [("ret",)]})
        m = macho.parse(asm.build(chained_pointers=True))
        self.assertEqual(sorted(set(m.selrefs.values())), ["viewDidLoad"])
        self.assertEqual([c.name for c in m.classes], ["VC"])

    def test_corrupt_binary_raises_valueerror(self):  # Review Focus 3
        asm = MachOAsm()
        asm.objc_class("VC", {"viewDidLoad": [("ret",)]})
        data = asm.build()
        for cut in (40, 600, len(data) // 2, len(data) - 8):
            with self.assertRaises(ValueError):
                macho.parse(data[:cut])

    def test_encrypted_flag(self):
        self.assertTrue(macho.parse(MachOAsm().build(encrypted=True)).encrypted)
        self.assertFalse(macho.parse(MachOAsm().build()).encrypted)

    def test_not_macho_returns_none(self):
        self.assertIsNone(macho.parse(b"PK\x03\x04junk"))
        self.assertIsNone(macho.parse(b""))

    def test_fat_without_arm64_returns_none(self):
        data = MachOAsm().build(fat_with_armv7=True)
        # drop the arm64 entry: nfat_arch = 1 keeps only armv7
        data = data[:4] + (1).to_bytes(4, "big") + data[8:]
        self.assertIsNone(macho.parse(data))

    def test_read_and_cstring(self):
        asm = MachOAsm()
        asm.function("_f", [("adrp_add", 0, "cstring", "hello"), ("ret",)])
        m = macho.parse(asm.build())
        addr = [a for a, s in _cstrings(m) if s == "hello"][0]
        self.assertEqual(m.read(addr, 5), b"hello")
        self.assertIsNone(m.cstring(0x10))

    def test_endless_uleb_raises_valueerror(self):  # review: quadratic ULEB
        with self.assertRaises(ValueError):
            macho._uleb(b"\xff" * 64 + b"\x01", 0, 65)

    def test_bind_opcode_bomb_raises_valueerror(self):  # review: memory
        m = macho.parse(MachOAsm().build())
        bomb = bytes([0x71, 0x00, 0x40]) + b"_x\0" + \
            (bytes([0xC0]) + _uleb(1 << 20) + b"\0") * 60
        with self.assertRaises(ValueError):
            m._bind_opcodes(bomb)

    def test_long_symbol_names_are_capped(self):
        asm = MachOAsm()
        asm.function("_" + "a" * 10000, [("ret",)])
        m = macho.parse(asm.build())
        self.assertLessEqual(max(len(n) for n in m.symbols.values()), 4096)

    def test_last_pointer_of_a_chain_decodes(self):  # review: next = 0
        asm = MachOAsm()
        asm.function("_f", [("adrp_ldr", 1, "sel", "viewDidLoad"), ("ret",)])
        asm.objc_class("VC", {"viewDidLoad": [("ret",)]})
        data = bytearray(asm.build(chained_pointers=True))
        m = macho.parse(bytes(data))
        for key in ("__DATA,__objc_selrefs", "__DATA,__objc_classlist"):
            sec = m.sections[key]
            for o in range(sec.offset, sec.offset + sec.size, 8):
                v = struct.unpack_from("<Q", data, o)[0]
                struct.pack_into("<Q", data, o, v & ((1 << 36) - 1))
        m = macho.parse(bytes(data))
        self.assertEqual(sorted(set(m.selrefs.values())), ["viewDidLoad"])
        self.assertEqual([c.name for c in m.classes], ["VC"])


def _uleb(v):
    out = bytearray()
    while True:
        b, v = v & 0x7F, v >> 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def _cstrings(m):
    sec = m.sections["__TEXT,__cstring"]
    data = m.read(sec.addr, sec.size)
    pos = 0
    for part in data.split(b"\0"):
        yield sec.addr + pos, part.decode()
        pos += len(part) + 1


if __name__ == "__main__":
    unittest.main()
