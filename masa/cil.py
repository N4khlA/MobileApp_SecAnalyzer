"""Read .NET assemblies (ECMA-335): string literals, embedded files, and the
IL code far enough to see a certificate check that accepts everything.

Only the metadata masa needs is decoded. The string literals never depend on
the tables: when those are damaged, only code and embedded files are lost.
"""

import re
import struct
from typing import Dict, Iterator, List, Optional, Tuple

# OverflowError: an offset too big for this Python, which no file can hold
_BAD = (struct.error, IndexError, ValueError, OverflowError)


class NotDotNet(ValueError):
    """A PE file without .NET metadata: a native Windows program."""


# ----------------------------------------------------------------- tables

# II.22: each table's columns. A number is that many bytes; S, G and B index
# the string, GUID and blob heaps; "t06" indexes table 6; a name is a coded
# index into one of several tables (II.24.2.6).
_CODED = {
    "TypeDefOrRef": (0x02, 0x01, 0x1B),
    "HasConstant": (0x04, 0x08, 0x17),
    "HasCustomAttribute": (
        0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11,
        0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B),
    "CustomAttributeType": (None, None, 0x06, 0x0A, None),
    "HasFieldMarshal": (0x04, 0x08),
    "HasDeclSecurity": (0x02, 0x06, 0x20),
    "MemberRefParent": (0x02, 0x01, 0x1A, 0x06, 0x1B),
    "HasSemantics": (0x14, 0x17),
    "MethodDefOrRef": (0x06, 0x0A),
    "MemberForwarded": (0x04, 0x06),
    "Implementation": (0x26, 0x23, 0x27),
    "ResolutionScope": (0x00, 0x1A, 0x23, 0x01),
    "TypeOrMethodDef": (0x02, 0x06),
}
_TABLES = {n: cols.split() for n, cols in {
    0x00: "2 S G G G", 0x01: "ResolutionScope S S",
    0x02: "4 S S TypeDefOrRef t04 t06", 0x03: "t04", 0x04: "2 S B",
    0x05: "t06", 0x06: "4 2 2 S B t08", 0x07: "t08", 0x08: "2 2 S",
    0x09: "t02 TypeDefOrRef", 0x0A: "MemberRefParent S B",
    0x0B: "2 HasConstant B", 0x0C: "HasCustomAttribute CustomAttributeType B",
    0x0D: "HasFieldMarshal B", 0x0E: "2 HasDeclSecurity B", 0x0F: "2 4 t02",
    0x10: "4 t04", 0x11: "B", 0x12: "t02 t14", 0x13: "t14",
    0x14: "2 S TypeDefOrRef", 0x15: "t02 t17", 0x16: "t17", 0x17: "2 S B",
    0x18: "2 t06 HasSemantics", 0x19: "t02 MethodDefOrRef MethodDefOrRef",
    0x1A: "S", 0x1B: "B", 0x1C: "2 MemberForwarded S t1A", 0x1D: "4 t04",
    0x1E: "4 4", 0x1F: "4", 0x20: "4 2 2 2 2 4 B S S", 0x21: "4",
    0x22: "4 4 4", 0x23: "2 2 2 2 4 B S S B", 0x24: "4 t23",
    0x25: "4 4 4 t23", 0x26: "4 S B", 0x27: "4 4 S S Implementation",
    0x28: "4 4 S Implementation", 0x29: "t02 t02", 0x2A: "2 2 TypeOrMethodDef S",
    0x2B: "MethodDefOrRef B", 0x2C: "t2A TypeDefOrRef"}.items()}


class _Tables:
    """The #~ stream: rows(n) and row(n, i) give a table's columns as ints."""

    def __init__(self, data: bytes) -> None:
        try:
            heaps, = struct.unpack_from("<B", data, 6)
            valid, = struct.unpack_from("<Q", data, 8)
            present = [n for n in range(64) if valid >> n & 1]
            if any(n not in _TABLES for n in present):
                raise ValueError("unknown metadata table")
            counts = struct.unpack_from("<%dI" % len(present), data, 24)
        except struct.error as exc:
            raise ValueError("metadata tables are truncated") from exc
        self.data = data
        self.count: Dict[int, int] = dict(zip(present, counts))
        pos = 24 + 4 * len(present) + (4 if heaps & 0x40 else 0)
        self._at: Dict[int, Tuple[int, struct.Struct]] = {}
        for n in present:
            row = struct.Struct("<" + "".join(
                self._column(c, heaps) for c in _TABLES[n]))
            self._at[n] = pos, row
            pos += row.size * self.count[n]
        if pos > len(data):
            raise ValueError("metadata tables are truncated")

    def _column(self, col: str, heaps: int) -> str:
        if col in ("2", "4"):
            return "H" if col == "2" else "I"
        if col in ("S", "G", "B"):
            return "I" if heaps & {"S": 1, "G": 2, "B": 4}[col] else "H"
        if col in _CODED:
            targets = _CODED[col]
            most = max(self.count.get(t, 0) for t in targets if t is not None)
            return "I" if most >= 1 << (16 - _bits(targets)) else "H"
        return "I" if self.count.get(int(col[1:], 16), 0) >= 1 << 16 else "H"

    def row(self, n: int, i: int) -> Tuple[int, ...]:
        """Row i (from 1) of table n."""
        if not 1 <= i <= self.count.get(n, 0):
            raise ValueError("metadata index out of range")
        pos, row = self._at[n]
        return row.unpack_from(self.data, pos + row.size * (i - 1))


def _bits(targets) -> int:
    return (len(targets) - 1).bit_length()


def _decode(coded: int, name: str) -> Tuple[Optional[int], int]:
    """(table, row) of a coded index."""
    targets = _CODED[name]
    bits = _bits(targets)
    tag = coded & ((1 << bits) - 1)
    return targets[tag] if tag < len(targets) else None, coded >> bits


# --------------------------------------------------------------- assembly

class Assembly:
    """One PE image. Raises NotDotNet for a native program and ValueError
    for a damaged file; later calls raise only ValueError."""

    def __init__(self, pe: bytes) -> None:
        self.pe = pe
        self._sections: List[Tuple[int, int, int]] = []
        self.streams = self._read_streams()
        self._names = self.streams.get("#Strings", b"")
        self._tables: Optional[_Tables] = None
        self.name = self._module_name()

    @property
    def tables(self) -> _Tables:
        if self._tables is None:
            self._tables = _Tables(self.streams.get("#~") or
                                   self.streams.get("#-") or b"")
        return self._tables

    def _offset(self, rva: int) -> int:
        for start, size, raw in self._sections:
            if start <= rva < start + size:
                return rva - start + raw
        raise ValueError("not a readable .NET assembly")

    def _read_streams(self) -> Dict[str, bytes]:
        """The metadata streams (II.24-25)."""
        pe = self.pe
        try:
            if pe[:2] != b"MZ":
                raise ValueError("not a readable .NET assembly")
            head, = struct.unpack_from("<I", pe, 0x3C)
            if pe[head:head + 4] != b"PE\0\0":
                raise ValueError("not a readable .NET assembly")
            sections, = struct.unpack_from("<H", pe, head + 6)
            opt_size, = struct.unpack_from("<H", pe, head + 20)
            opt = head + 24
            wide = struct.unpack_from("<H", pe, opt)[0] == 0x20B
            cli, = struct.unpack_from("<I", pe, opt + (112 if wide else 96) + 14 * 8)
            if not cli:
                raise NotDotNet("not a .NET assembly")

            for i in range(sections):
                vsize, start, rsize, raw = struct.unpack_from(
                    "<4I", pe, opt + opt_size + 40 * i + 8)
                self._sections.append((start, max(vsize, rsize), raw))
            self._cli = self._offset(cli)
            root = self._offset(
                struct.unpack_from("<I", pe, self._cli + 8)[0])
            if pe[root:root + 4] != b"BSJB":
                raise ValueError("not a readable .NET assembly")
            pos = root + 16 + struct.unpack_from("<I", pe, root + 12)[0]
            count, = struct.unpack_from("<H", pe, pos + 2)
            pos += 4
            out = {}
            for _ in range(count):
                off, size = struct.unpack_from("<2I", pe, pos)
                end = pe.find(b"\0", pos + 8, pos + 40)
                if end < 0:
                    raise ValueError("not a readable .NET assembly")
                out[pe[pos + 8:end].decode("ascii", "replace")] = \
                    pe[root + off:root + off + size]
                pos += 8 + ((end - pos - 8 + 4) & ~3)   # padded to 4 bytes
            return out
        except (struct.error, IndexError, OverflowError) as exc:
            raise ValueError("not a readable .NET assembly") from exc

    def _string(self, at: int) -> str:
        end = self._names.find(b"\0", at)
        if end < 0:
            raise ValueError("metadata string out of range")
        return self._names[at:end].decode("utf-8", "replace")

    def blob(self, at: int) -> bytes:
        """An entry of the #Blob heap, such as a method's signature."""
        heap = self.streams.get("#Blob", b"")
        first = heap[at]
        if first < 0x80:
            return heap[at + 1:at + 1 + first]
        skip = 2 if first < 0xC0 else 4
        size = int.from_bytes(heap[at:at + skip], "big") & \
            (0x3FFF if skip == 2 else 0x1FFFFFFF)
        return heap[at + skip:at + skip + size]

    def _module_name(self) -> str:
        """The file name it was compiled as; "" when the tables are bad."""
        try:
            return self._string(self.tables.row(0x00, 1)[1])
        except _BAD:
            return ""

    def user_string(self, token: int) -> str:
        """The literal an `ldstr` with this token loads, "" when unreadable."""
        heap = self.streams.get("#US", b"")
        found = _user_strings(heap[(token & 0xFFFFFF) - 1:], limit=1)
        return found[0] if found else ""

    def strings(self) -> List[str]:
        """Every literal the C# code loads (`ldstr`)."""
        return _user_strings(self.streams.get("#US", b""))

    def resources(self) -> List[Tuple[str, bytes]]:
        """(name, content) of the files embedded in this assembly."""
        out = []
        try:
            count = self.tables.count.get(0x28, 0)
            if not count:
                return out
            rva, size = struct.unpack_from("<2I", self.pe, self._cli + 24)
            base = self._offset(rva)
            for i in range(1, count + 1):
                at, _flags, name, where = self.tables.row(0x28, i)
                if where:           # kept in another file
                    continue
                length, = struct.unpack_from("<I", self.pe, base + at)
                if at + 4 + length > size or \
                        base + at + 4 + length > len(self.pe):
                    raise ValueError("embedded file out of range")
                out.append((self._string(name),
                            self.pe[base + at + 4:base + at + 4 + length]))
            return out
        except (struct.error, IndexError, OverflowError) as exc:
            raise ValueError("embedded files are not readable") from exc

    # ---- code ----

    def methods(self) -> Iterator[Tuple[int, str]]:
        """(MethodDef row, "Namespace.Type.Method") for every method."""
        tables = self.tables
        types = tables.count.get(0x02, 0)
        total = tables.count.get(0x06, 0)
        for t in range(1, types + 1):
            row = tables.row(0x02, t)
            last = tables.row(0x02, t + 1)[5] if t < types else total + 1
            owner = ".".join(x for x in (self._string(row[2]),
                                         self._string(row[1])) if x)
            for m in range(row[5], min(last, total + 1)):
                yield m, "%s.%s" % (owner, self._string(tables.row(0x06, m)[3]))

    def code(self, method: int) -> bytes:
        """The IL of a method; b"" for one without a body, or whose body is
        machine code (ImplFlags, II.23.1.11)."""
        rva, flags = self.tables.row(0x06, method)[:2]
        if not rva or flags & 3:
            return b""
        at = self._offset(rva)
        try:
            first = self.pe[at]
            if first & 3 == 2:      # tiny header: the size is in this byte
                at, size = at + 1, first >> 2
            else:
                words = struct.unpack_from("<H", self.pe, at)[0] >> 12
                size, = struct.unpack_from("<I", self.pe, at + 4)
                at += 4 * words
        except (struct.error, IndexError) as exc:
            raise ValueError("method body out of range") from exc
        if at + size > len(self.pe):
            raise ValueError("method body out of range")
        return self.pe[at:at + size]

    def called(self, token: int) -> Tuple[str, str]:
        """(type, method) names behind a call's token, "" when unknown."""
        table, row = token >> 24, token & 0xFFFFFF
        if table == 0x2B:           # a generic method's instantiation
            coded = self.tables.row(0x2B, row)[0]
            found, row = _decode(coded, "MethodDefOrRef")
            table = found if found is not None else 0
        if table == 0x06:
            return "", self._string(self.tables.row(0x06, row)[3])
        if table != 0x0A:
            return "", ""
        parent, name, _sig = self.tables.row(0x0A, row)
        kind, at = _decode(parent, "MemberRefParent")
        owner = self._string(self.tables.row(kind, at)[1]) \
            if kind in (0x01, 0x02) else ""
        return owner, self._string(name)


def _user_strings(heap: bytes, limit: int = -1) -> List[str]:
    """Every literal the C# code loads (`ldstr`), from the #US heap: blobs
    of UTF-16 with a compressed length and one trailing flag byte."""
    out, pos, end = [], 1, len(heap)
    while pos < end and len(out) != limit:
        first = heap[pos]
        if first < 0x80:
            size, pos = first, pos + 1
        elif first < 0xC0:
            size = int.from_bytes(heap[pos:pos + 2], "big") & 0x3FFF
            pos += 2
        else:
            size = int.from_bytes(heap[pos:pos + 4], "big") & 0x1FFFFFFF
            pos += 4
        if pos + size > end:
            break
        if size > 1:
            out.append(heap[pos:pos + size - 1].decode("utf-16-le", "replace"))
        pos += size
    return out



# --------------------------------------------------------------------- IL

# III.1.2: operand bytes of the opcodes that take any; the rest take none
_OPERANDS = {op: size for size, ops in {
    1: [0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x1F, *range(0x2B, 0x38), 0xDE,
        0xFE12, 0xFE19],
    2: [0xFE09, 0xFE0A, 0xFE0B, 0xFE0C, 0xFE0D, 0xFE0E],
    4: [0x20, 0x22, 0x27, 0x28, 0x29, *range(0x38, 0x45), *range(0x6F, 0x76),
        0x79, *range(0x7B, 0x82), 0x8C, 0x8D, 0x8F, 0xA3, 0xA4, 0xA5, 0xC2,
        0xC6, 0xD0, 0xDD, 0xFE06, 0xFE07, 0xFE15, 0xFE16, 0xFE1C],
    8: [0x21, 0x23]}.items() for op in ops}
_NOP, _LDNULL, _LDC_1, _DUP, _RET = 0x00, 0x14, 0x17, 0x25, 0x2A
_CALL, _CALLVIRT, _NEWOBJ, _LDFTN = 0x28, 0x6F, 0x73, 0xFE06
_BR = {0x2B, 0x38}
_BRANCHES = {*range(0x2C, 0x38), *range(0x39, 0x46), 0xDD, 0xDE}
_LDLOC = {*range(0x06, 0x0A), 0x11, 0xFE0C}
_STLOC = {*range(0x0A, 0x0E), 0x13, 0xFE0E}
_THROW = {0x7A, 0xFE1A}
# what may sit between a lambda and the call that receives it: creating and
# caching the delegate, and constant arguments
_BETWEEN = {_NOP, _LDNULL, _DUP, _NEWOBJ, 0x7E, 0x80, *range(0x15, 0x21),
            *_BR, *_LDLOC, *_STLOC}


def instructions(code: bytes) -> Iterator[Tuple[int, int, int]]:
    """(offset, opcode, operand) in file order; two-byte opcodes are 0xFExx
    and a switch's operand is its number of targets."""
    pos, end = 0, len(code)
    while pos < end:
        start, op = pos, code[pos]
        pos += 1
        if op == 0xFE:
            if pos >= end:
                raise ValueError("IL is truncated")
            op = 0xFE00 | code[pos]
            pos += 1
        size = 4 if op == 0x45 else _OPERANDS.get(op, 0)
        if pos + size > end:
            raise ValueError("IL is truncated")
        arg = int.from_bytes(code[pos:pos + size], "little")
        pos += size
        if op == 0x45:
            pos += 4 * arg
        yield start, op, arg


def always_true(code: bytes) -> bool:
    """Whether a method can only return true: no branch, no throw, and the
    constant 1 (perhaps through a local, as debug builds do) returned."""
    ops = [op for _at, op, _arg in instructions(code) if op != _NOP]
    if any(op in _BRANCHES or op in _THROW for op in ops):
        return False
    if len(ops) >= 5 and ops[-1] == _RET and ops[-2] in _LDLOC and \
            ops[-3] in _BR and ops[-4] in _STLOC:
        return ops[-5] == _LDC_1
    return ops[-2:] == [_LDC_1, _RET]


# the properties .NET, Xamarin.iOS and MAUI take a certificate check through
_CERT_SETTERS = {
    "set_ServerCertificateValidationCallback",
    "set_ServerCertificateCustomValidationCallback",
    "set_RemoteCertificateValidationCallback",
}
_CERT_DELEGATE = "RemoteCertificateValidationCallback"
_ACCEPT_ANY = "get_DangerousAcceptAnyServerCertificateValidator"


def accept_all_checks(asm: Assembly) -> List[Tuple[str, str]]:
    """(method, what it does) wherever the code installs a TLS certificate
    check that accepts every certificate."""
    out = []
    for method, where in asm.methods():
        try:
            code = asm.code(method)
            # cheap test first: a call needs at least 5 bytes
            if len(code) >= 5:
                out.extend((where, text) for text in _accepting(asm, code))
        except _BAD:
            continue                # one odd body does not hide the others
    return out


def _accepting(asm: Assembly, code: bytes) -> Iterator[str]:
    given = None                    # MethodDef row of the lambda just loaded
    stored = False                  # it became a RemoteCertificate... delegate
    for _at, op, arg in [*instructions(code), (len(code), _RET, 0)]:
        text = ""
        if op in (_CALL, _CALLVIRT, _NEWOBJ):
            owner, name = asm.called(arg)
            if name == _ACCEPT_ANY:
                yield "HttpClientHandler." + _ACCEPT_ANY[4:]
            elif name in _CERT_SETTERS:
                text = name[4:]
            elif owner == "SslStream" and name == ".ctor":
                text = "SslStream check"
            elif owner == _CERT_DELEGATE and name == ".ctor":
                stored = True       # wait: a setter may name it better
        if not text and op in _BETWEEN and op != _LDFTN:
            continue
        # returned, kept in a field or passed on: the delegate's type alone
        # says it decides which certificates to trust
        text = text or (_CERT_DELEGATE if stored else "")
        if given and text and always_true(asm.code(given)):
            yield "%s = a callback that always returns true" % text
        stored = False
        given = arg & 0xFFFFFF if op == _LDFTN and arg >> 24 == 0x06 else None


# System.Security.Cryptography: (type, method) -> rule; a provider's
# constructor counts like the factory
_WEAK_CALLS = {
    ("DES", "Create"): "CRY-001", ("TripleDES", "Create"): "CRY-001",
    ("DESCryptoServiceProvider", ".ctor"): "CRY-001",
    ("TripleDESCryptoServiceProvider", ".ctor"): "CRY-001",
    ("MD5", "Create"): "CRY-002", ("MD5", "HashData"): "CRY-002",
    ("MD5CryptoServiceProvider", ".ctor"): "CRY-002",
}
_CIPHERS = ("SymmetricAlgorithm", "Aes", "Rijndael", "DES", "TripleDES", "RC2")
_ECB = 2                            # CipherMode.ECB


def _int(op: int, arg: int) -> Optional[int]:
    """The constant an ldc.i4 form pushes, None for other instructions."""
    if 0x15 <= op <= 0x1E:          # ldc.i4.m1 .. ldc.i4.8
        return op - 0x16
    if op in (0x1F, 0x20):          # ldc.i4.s, ldc.i4
        return arg
    return None


def weak_crypto(asm: Assembly) -> List[Tuple[str, str, str]]:
    """(rule id, method, what) for each DES, 3DES or MD5 object the code
    makes and each cipher it puts in ECB mode."""
    out = []
    for method, where in asm.methods():
        try:
            pushed = None
            for _at, op, arg in instructions(asm.code(method)):
                if op in (_CALL, _CALLVIRT, _NEWOBJ):
                    owner, name = asm.called(arg)
                    rid = _WEAK_CALLS.get((owner, name))
                    if rid:
                        out.append((rid, where, "new " + owner
                                    if name == ".ctor" else
                                    "%s.%s" % (owner, name)))
                    elif name == "set_Mode" and pushed == _ECB and \
                            owner.startswith(_CIPHERS):
                        out.append(("CRY-005", where,
                                    "%s.Mode = CipherMode.ECB" % owner))
                pushed = _int(op, arg)
        except _BAD:
            continue                # one odd body does not hide the others
    return out


# where a phone app keeps settings: SharedPreferences on Android, in
# plain XML (Xamarin.Essentials and MAUI Preferences write there too)
_PREF_SETTERS = {("Preferences", "Set"), ("IPreferences", "Set"),
                 ("ISharedPreferencesEditor", "PutString")}
_LDSTR = 0x72
# the secret names of masa/dexcode.py's putString check
SECRET_NAME = re.compile(r"(?i)pass(?:word|wd|phrase|code)|pwd|secret|"
                         r"token(?!iz)|api_?key|credential")


def preference_secrets(asm: Assembly) -> List[Tuple[str, str]]:
    """(method, what) for each string kept in preferences under a key that
    names a secret; the key is the first literal loaded after the last call."""
    out = []
    for method, where in asm.methods():
        try:
            key, last = None, None
            for _at, op, arg in instructions(asm.code(method)):
                if op == _LDSTR and key is None:
                    key = asm.user_string(arg)
                elif op in (_CALL, _CALLVIRT, _NEWOBJ):
                    owner, name = asm.called(arg)
                    # a flag or number pushed last is no stored secret
                    if (owner, name) in _PREF_SETTERS and key and \
                            SECRET_NAME.search(key) and _int(*last) is None:
                        out.append((where, '%s.%s("%s")' % (owner, name,
                                                             key[:40])))
                    key = None
                last = (op, arg)
        except _BAD:
            continue
    return out
