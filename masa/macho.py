"""Mach-O reader for iOS app binaries: the arm64 slice's sections, symbols,
imports, Objective-C metadata and literals, stdlib only.

parse() returns None for input that is not an arm64 Mach-O (or a fat binary
without an arm64 slice) and raises ValueError for a corrupt one, so a caller
can fall back to strings and say why. Imports are resolved from the indirect
symbol table (stubs and GOT slots), and imported classes from bind opcodes
(LC_DYLD_INFO) or chained-fixup imports (LC_DYLD_CHAINED_FIXUPS).
"""

import struct
from collections import namedtuple
from typing import Dict, List, Optional

Section = namedtuple("Section", "addr offset size")
ObjcClass = namedtuple("ObjcClass", "name methods")

_FAT, _FAT64, _MH64 = 0xCAFEBABE, 0xCAFEBABF, 0xFEEDFACF
_ARM64 = 0x0100000C
_LC_SEGMENT_64, _LC_SYMTAB, _LC_DYSYMTAB = 0x19, 0x2, 0xB
_LC_ENCRYPTION_INFO_64, _LC_FUNCTION_STARTS = 0x2C, 0x26
_LC_DYLD_INFO, _LC_DYLD_INFO_ONLY = 0x22, 0x80000022
_LC_DYLD_CHAINED_FIXUPS = 0x80000034
_S_ZEROFILL, _S_NON_LAZY, _S_LAZY, _S_STUBS = 0x1, 0x6, 0x7, 0x8
_INDIRECT_LOCAL, _INDIRECT_ABS = 0x80000000, 0x40000000
_CLASS_PREFIX = "_OBJC_CLASS_$_"
_MAX_NAME = 4096                      # longest symbol name kept, like cstring()


def parse(data: bytes) -> Optional["MachO"]:
    """The arm64 slice of a Mach-O or fat binary; None if there is none."""
    if len(data) < 8:
        return None
    magic = struct.unpack_from(">I", data)[0]
    if magic in (_FAT, _FAT64):
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > 32:        # Java class files share 0xCAFEBABE
            return None
        size = 20 if magic == _FAT else 32
        if 8 + nfat * size > len(data):
            raise ValueError("fat header past end of file")
        for i in range(nfat):
            at = 8 + i * size
            if magic == _FAT:
                cpu, _sub, off, length = struct.unpack_from(">iiII", data, at)
            else:
                cpu, _sub, off, length = struct.unpack_from(">iiQQ", data, at)
            if cpu == _ARM64:
                if off + length > len(data):
                    raise ValueError("arm64 slice past end of file")
                return _build(data[off:off + length])
        return None
    if struct.unpack_from("<I", data)[0] != _MH64:
        return None
    if struct.unpack_from("<i", data, 4)[0] != _ARM64:
        return None
    return _build(data)


def _build(data):
    try:
        return MachO(data)
    except (struct.error, IndexError, UnicodeDecodeError) as e:
        raise ValueError("corrupt Mach-O: %s" % e)


class MachO:
    """One arm64 Mach-O image. Addresses are virtual addresses."""

    def __init__(self, data: bytes):
        self.data = data
        self.encrypted = False
        self.sections: Dict[str, Section] = {}
        self.symbols: Dict[int, str] = {}
        self.stubs: Dict[int, str] = {}
        self.got: Dict[int, str] = {}
        self.objc_stubs: Dict[int, str] = {}
        self.selrefs: Dict[int, str] = {}
        self.classrefs: Dict[int, str] = {}
        self.cfstrings: Dict[int, str] = {}
        self.classes: List[ObjcClass] = []
        self.ivars: Dict[int, str] = {}   # ivar offset variable -> Class.ivar
        self.function_starts: List[int] = []
        self._segments = []               # (name, vmaddr, vmsize, fileoff, filesize)
        self._typed = []                  # (Section, type, reserved1, reserved2)
        self._binds: Dict[int, str] = {}
        self._imports: List[str] = []     # chained-fixup imports by ordinal
        self._load_commands()
        self.text_vmaddr = next((s[1] for s in self._segments
                                 if s[0] == "__TEXT"), 0)
        self._read_imports()
        self._read_objc()

    # -- raw access --------------------------------------------------------
    def _check(self, off, n, what):
        if off < 0 or n < 0 or off + n > len(self.data):
            raise ValueError("%s past end of file" % what)

    def _offset(self, addr):
        for _name, vm, _vms, fo, fsz in self._segments:
            if vm <= addr < vm + fsz:
                return fo + addr - vm
        return None

    def read(self, addr: int, n: int) -> bytes:
        off = self._offset(addr)
        if off is None:
            raise ValueError("address %#x not in the file" % addr)
        self._check(off, n, "read at %#x" % addr)
        return self.data[off:off + n]

    def cstring(self, addr: int) -> Optional[str]:
        off = self._offset(addr)
        if off is None or off >= len(self.data):
            return None
        end = self.data.find(b"\0", off, off + 4096)
        if end < 0:
            return None
        return self.data[off:end].decode("utf-8", "replace")

    def _raw(self, addr):
        return struct.unpack("<Q", self.read(addr, 8))[0]

    def ptr(self, addr: int) -> int:
        """The pointer stored at addr, chained-fixup rebases decoded."""
        return self._decode(self._raw(addr))

    def _decode(self, v):
        if self._chained and not v >> 63:
            # a rebase; the last one in a chain has no high bits at all
            v &= (1 << 36) - 1
            if 0 < v < self.text_vmaddr:
                v += self.text_vmaddr
            return v
        if v >> 36:
            v &= (1 << 36) - 1
            if v < self.text_vmaddr:
                v += self.text_vmaddr
        return v

    def _bound(self, addr):
        """The symbol bound at addr, or None for a plain pointer."""
        if addr in self._binds:
            return self._binds[addr]
        if self._imports:
            v = self._raw(addr)
            if v >> 63:
                ordinal = v & 0xFFFFFF
                if ordinal < len(self._imports):
                    return self._imports[ordinal]
        return None

    # -- load commands -----------------------------------------------------
    def _load_commands(self):
        d = self.data
        self._check(0, 32, "header")
        ncmds, sizeofcmds = struct.unpack_from("<II", d, 16)
        self._check(32, sizeofcmds, "load commands")
        at, end = 32, 32 + sizeofcmds
        symtab = dysym = fstarts = info = chained = None
        for _ in range(ncmds):
            if at + 8 > end:
                raise ValueError("load command past sizeofcmds")
            cmd, size = struct.unpack_from("<II", d, at)
            if size < 8 or at + size > end:
                raise ValueError("bad load command size")
            if cmd == _LC_SEGMENT_64:
                self._segment(at)
            elif cmd == _LC_SYMTAB:
                symtab = struct.unpack_from("<IIII", d, at + 8)
            elif cmd == _LC_DYSYMTAB:
                dysym = struct.unpack_from("<II", d, at + 56)
            elif cmd == _LC_ENCRYPTION_INFO_64:
                self.encrypted = struct.unpack_from("<I", d, at + 16)[0] != 0
            elif cmd == _LC_FUNCTION_STARTS:
                fstarts = struct.unpack_from("<II", d, at + 8)
            elif cmd in (_LC_DYLD_INFO, _LC_DYLD_INFO_ONLY):
                info = struct.unpack_from("<8I", d, at + 8)
            elif cmd == _LC_DYLD_CHAINED_FIXUPS:
                chained = struct.unpack_from("<II", d, at + 8)
            at += size
        self._symtab, self._dysym = symtab, dysym
        self._fstarts, self._info, self._chained = fstarts, info, chained

    def _segment(self, at):
        d = self.data
        segname = d[at + 8:at + 24].rstrip(b"\0").decode("latin-1")
        vm, vms, fo, fsz = struct.unpack_from("<QQQQ", d, at + 24)
        nsects = struct.unpack_from("<I", d, at + 64)[0]
        if fsz:
            self._check(fo, fsz, "segment %s" % segname)
        self._segments.append((segname, vm, vms, fo, fsz))
        for i in range(nsects):
            q = at + 72 + 80 * i
            sect = d[q:q + 16].rstrip(b"\0").decode("latin-1")
            seg = d[q + 16:q + 32].rstrip(b"\0").decode("latin-1")
            addr, size, off = struct.unpack_from("<QQI", d, q + 32)
            flags, r1, r2 = struct.unpack_from("<III", d, q + 64)
            kind = flags & 0xFF
            if kind != _S_ZEROFILL and off:
                self._check(off, size, "section %s,%s" % (seg, sect))
            s = Section(addr, off, size)
            self.sections["%s,%s" % (seg, sect)] = s
            self._typed.append((s, kind, r1, r2))

    def _named(self, sect):
        return [s for k, s in self.sections.items()
                if k.split(",", 1)[1] == sect]

    # -- symbols and imports -----------------------------------------------
    def _read_imports(self):
        d = self.data
        names = []
        if self._symtab:
            symoff, nsyms, stroff, strsize = self._symtab
            self._check(symoff, 16 * nsyms, "symbol table")
            self._check(stroff, strsize, "string table")
            by_strx = {}
            for i in range(nsyms):
                strx, ntype, _sect, _desc, value = struct.unpack_from(
                    "<IBBHQ", d, symoff + 16 * i)
                name = by_strx.get(strx)
                if name is None:
                    name = ""
                    if 0 < strx < strsize:
                        start = stroff + strx
                        stop = min(start + _MAX_NAME, stroff + strsize)
                        end = d.find(b"\0", start, stop)
                        name = d[start:end if end >= 0 else stop].decode(
                            "utf-8", "replace")
                    by_strx[strx] = name
                names.append(name)
                if not ntype & 0xE0 and ntype & 0x0E == 0x0E and value \
                        and name:
                    self.symbols.setdefault(value, name)
        if self._dysym and self._dysym[1]:
            ind_off, nind = self._dysym
            self._check(ind_off, 4 * nind, "indirect symbol table")
            indirect = struct.unpack_from("<%dI" % nind, d, ind_off)
            for sec, kind, r1, r2 in self._typed:
                if kind == _S_STUBS and r2:
                    step, target = r2, self.stubs
                elif kind in (_S_NON_LAZY, _S_LAZY):
                    step, target = 8, self.got
                else:
                    continue
                for k in range(sec.size // step):
                    if r1 + k >= nind:
                        break
                    idx = indirect[r1 + k]
                    if idx & (_INDIRECT_LOCAL | _INDIRECT_ABS) or \
                            idx >= len(names):
                        continue
                    target[sec.addr + k * step] = names[idx]
        if self._info:
            for off, size in ((self._info[2], self._info[3]),
                              (self._info[4], self._info[5]),
                              (self._info[6], self._info[7])):
                if size:
                    self._check(off, size, "bind opcodes")
                    self._bind_opcodes(d[off:off + size])
        if self._chained:
            self._chained_imports(*self._chained)
        if self._fstarts:
            off, size = self._fstarts
            self._check(off, size, "function starts")
            addr, i, end = self.text_vmaddr, off, off + size
            while i < end:
                v, i = _uleb(d, i, end)
                if v == 0:
                    break
                addr += v
                self.function_starts.append(addr)

    def _bind_opcodes(self, ops):
        seg_addr, name, i, n = 0, None, 0, len(ops)
        addr = 0
        limit = max(len(self.data) // 8, 4096)  # a bind fills an 8-byte slot

        def bind(at):
            self._binds[at] = name
            if len(self._binds) > limit:
                raise ValueError("more binds than pointer slots")
        while i < n:
            op, imm = ops[i] & 0xF0, ops[i] & 0x0F
            i += 1
            if op == 0x20:                                  # dylib ordinal uleb
                _v, i = _uleb(ops, i, n)
            elif op == 0x40:                                # symbol name
                end = ops.find(b"\0", i)
                end = n if end < 0 else end
                name = ops[i:end].decode("utf-8", "replace")
                i = end + 1
            elif op == 0x60:                                # addend sleb
                _v, i = _uleb(ops, i, n)
            elif op == 0x70:                                # segment + offset
                off, i = _uleb(ops, i, n)
                if imm >= len(self._segments):
                    return
                seg_addr = self._segments[imm][1]
                addr = seg_addr + off
            elif op == 0x80:                                # add addr uleb
                v, i = _uleb(ops, i, n)
                addr = (addr + v) & 0xFFFFFFFFFFFFFFFF
            elif op == 0x90:                                # do bind
                bind(addr)
                addr += 8
            elif op == 0xA0:
                bind(addr)
                v, i = _uleb(ops, i, n)
                addr = (addr + 8 + v) & 0xFFFFFFFFFFFFFFFF
            elif op == 0xB0:
                bind(addr)
                addr += 8 + imm * 8
            elif op == 0xC0:
                count, i = _uleb(ops, i, n)
                skip, i = _uleb(ops, i, n)
                for _ in range(count):
                    bind(addr)
                    addr += 8 + skip
            elif op == 0xD0:                                # threaded: arm64e
                return
            # 0x00 done, 0x10/0x30 ordinals, 0x50 type: nothing to keep

    def _chained_imports(self, off, size):
        d = self.data
        self._check(off, size, "chained fixups")
        if size < 28:
            raise ValueError("chained fixups header too small")
        _ver, _starts, imp_off, sym_off, count, fmt, _sfmt = \
            struct.unpack_from("<7I", d, off)
        width = {1: 4, 2: 8, 3: 16}.get(fmt)
        if width is None:
            return
        self._check(off + imp_off, width * count, "chained imports")
        for k in range(count):
            q = off + imp_off + width * k
            if fmt == 3:
                name_off = struct.unpack_from("<Q", d, q)[0] >> 32
            else:
                name_off = struct.unpack_from("<I", d, q)[0] >> 9
            s = off + sym_off + name_off
            end = d.find(b"\0", s, min(s + _MAX_NAME, off + size))
            self._imports.append(d[s:end].decode("utf-8", "replace")
                                 if 0 <= s < off + size and end >= 0 else "")

    # -- Objective-C metadata and literals -------------------------------
    def _read_objc(self):
        for sec in self._named("__objc_selrefs"):
            for a in range(sec.addr, sec.addr + sec.size - 7, 8):
                name = self.cstring(self.ptr(a))
                if name is not None:
                    self.selrefs[a] = name
        for sec in self._named("__objc_classrefs"):
            for a in range(sec.addr, sec.addr + sec.size - 7, 8):
                bound = self._bound(a)
                if bound is not None:
                    if bound.startswith(_CLASS_PREFIX):
                        self.classrefs[a] = bound[len(_CLASS_PREFIX):]
                    continue
                name = self._class_name(self.ptr(a))
                if name:
                    self.classrefs[a] = name
        for sec in self._named("__cfstring"):
            for a in range(sec.addr, sec.addr + sec.size - 31, 32):
                flags = self._raw(a + 8) & 0xFFFFFFFF
                target, length = self.ptr(a + 16), self._raw(a + 24)
                if flags & 0x10 or flags == 0x7D0:            # UTF-16
                    try:
                        text = self.read(target, 2 * length).decode(
                            "utf-16-le", "replace")
                    except ValueError:
                        continue
                else:
                    text = self.cstring(target)
                if text is not None:
                    self.cfstrings[a] = text
        for sec in self._named("__objc_stubs"):
            for a in range(sec.addr, sec.addr + sec.size - 7, 32):
                w0, w1 = struct.unpack("<II", self.read(a, 8))
                ref = _adrp_ldr(a, w0, w1)
                if ref is not None and ref in self.selrefs:
                    self.objc_stubs[a] = self.selrefs[ref]
        for sec in self._named("__objc_classlist"):
            for a in range(sec.addr, sec.addr + sec.size - 7, 8):
                cls = self.ptr(a)
                name = self._class_name(cls)
                if not name:
                    continue
                methods = self._methods(self._ro(cls), False)
                self._ivars(self._ro(cls), name)
                meta = self._decode(self._raw_or0(cls))
                if meta and self._offset(meta) is not None:
                    methods += self._methods(self._ro(meta), True)
                self.classes.append(ObjcClass(name, methods))
        self.function_starts = sorted(set(self.function_starts))

    def _raw_or0(self, addr):
        try:
            return self._raw(addr)
        except ValueError:
            return 0

    def _ro(self, cls):
        if not cls or self._offset(cls) is None:
            return 0
        return self.ptr(cls + 32) & ~7

    def _class_name(self, cls):
        ro = self._ro(cls)
        if not ro or self._offset(ro) is None:
            return None
        return self.cstring(self.ptr(ro + 24))

    def _ivars(self, ro, cls_name):
        """Each instance variable's offset variable (Swift and Objective-C
        code reach a field through it: ldr x8, [var]; add x8, self, x8)."""
        lst = self.ptr(ro + 48) if ro and self._offset(ro) is not None else 0
        if not lst or self._offset(lst) is None:
            return
        size, count = struct.unpack("<II", self.read(lst, 8))
        if size < 32 or count > 4096:
            return
        for k in range(count):
            e = lst + 8 + size * k
            var, name = self.ptr(e), self.cstring(self.ptr(e + 8))
            if var and name:
                self.ivars[var] = "%s.%s" % (cls_name, name)

    def _methods(self, ro, is_class):
        if not ro or self._offset(ro) is None:
            return []
        lst = self.ptr(ro + 32)
        if not lst or self._offset(lst) is None:
            return []
        flags, count = struct.unpack("<II", self.read(lst, 8))
        out = []
        if flags & 0x80000000:                            # relative entries
            body = self.read(lst + 8, 12 * count)
            for k in range(count):
                f = lst + 8 + 12 * k
                n_off, _t, i_off = struct.unpack_from("<iii", body, 12 * k)
                if flags & 0x40000000:                    # direct selectors
                    sel = self.cstring(f + n_off)
                else:
                    sel = self.cstring(self.ptr(f + n_off))
                out.append((sel, f + 8 + i_off, is_class))
        else:
            size = flags & 0xFFFC
            if size < 24:
                raise ValueError("method list entry size %d" % size)
            body = self.read(lst + 8, size * count)
            for k in range(count):
                name, _t, imp = struct.unpack_from("<QQQ", body, size * k)
                out.append((self.cstring(self._decode(name)),
                            self._decode(imp), is_class))
        return out


def _uleb(buf, i, end):
    v = shift = 0
    while i < end:
        b = buf[i]
        i += 1
        v |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            return v, i
        if shift > 63:
            raise ValueError("ULEB128 longer than 64 bits")
    raise ValueError("truncated ULEB128")


def _adrp_ldr(pc, w0, w1):
    """The address an adrp + ldr (64-bit, unsigned offset) pair loads from."""
    if w0 & 0x9F000000 != 0x90000000 or w1 & 0xFFC00000 != 0xF9400000:
        return None
    imm = ((w0 >> 29) & 3) | ((w0 >> 5) & 0x7FFFF) << 2
    if imm & (1 << 20):
        imm -= 1 << 21
    return (pc & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF) * 8
