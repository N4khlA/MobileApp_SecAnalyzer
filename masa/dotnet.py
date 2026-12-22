""".NET assemblies in Xamarin, .NET MAUI and Unity (Mono) apps: the string
literals of the app's own C# are read here and scanned like dex strings.

An assembly reaches a phone in one of these shapes, all recognized by their
content (dotnet/android, Documentation/project-docs/AssemblyStores.md and
ApkSharedLibraries.md):

  - a plain PE file (Foo.dll: iOS, Unity, older Xamarin);
  - compressed, behind a 12-byte header: "XALZ" (LZ4 block) or, on the
    newest .NET for Android, "XAZS" (Zstandard);
  - many of them in one assembly store, "XABA": version 1 in
    assemblies/assemblies.blob, versions 2 and 3 in lib/<abi>/;
  - any of the above in the `payload` section of a stub ELF library
    (.NET 9 and later: libassemblies.<abi>.blob.so, lib_Foo.dll.so).
"""

import hashlib
import re
import struct
from typing import Dict, List, Optional, Set, Tuple

from . import native
from .coverage import UNREADABLE

STORE_MAGIC = b"XABA"
LZ4_MAGIC = b"XALZ"
ZSTD_MAGIC = b"XAZS"
MAX_ASSEMBLY_SIZE = 256 * 1024 * 1024
MAX_TOTAL_SIZE = 1024 * 1024 * 1024

# the runtime, the class library, the UI toolkits and Microsoft's own
# packages: never the app's code, and most of what a store holds
_FRAMEWORK = re.compile(
    r"(?i)^(?:System|Microsoft|_Microsoft|Mono|Xamarin|Java\.Interop|mscorlib|"
    r"netstandard|WindowsBase|Unity|UnityEngine|UnityEditor)(?:\.|$)")
# OverflowError: an offset too big for this Python, which no file can hold
_BAD = (struct.error, IndexError, ValueError, OverflowError)


class NotDotNet(ValueError):
    """A PE file without .NET metadata: a native Windows program."""


# ------------------------------------------------------------- containers

def payload(data: bytes) -> Optional[bytes]:
    """What a .NET stub library carries in its `payload` section, or None
    for any other file."""
    if not data.startswith(b"\x7fELF"):
        return None
    try:
        e = "<" if data[5] == 1 else ">"
        if data[4] == 2:
            shoff, = struct.unpack_from(e + "Q", data, 40)
            entsize, count, names = struct.unpack_from(e + "HHH", data, 58)
            fields, at = e + "QQ", 24
        else:
            shoff, = struct.unpack_from(e + "I", data, 32)
            entsize, count, names = struct.unpack_from(e + "HHH", data, 46)
            fields, at = e + "II", 16
        if not shoff or names >= count:
            return None
        strings, _size = struct.unpack_from(
            fields, data, shoff + names * entsize + at)
        for i in range(count):
            head = shoff + i * entsize
            start = strings + struct.unpack_from(e + "I", data, head)[0]
            if data[start:start + 8] == b"payload\0":
                off, size = struct.unpack_from(fields, data, head + at)
                return data[off:off + size]
    except _BAD:
        pass
    return None


def is_container(name: str, data: bytes) -> bool:
    """Whether scan() should read this file instead of the usual checks."""
    if data[:4] in (STORE_MAGIC, LZ4_MAGIC, ZSTD_MAGIC):
        return True
    if data[:2] == b"MZ":
        return name.lower().endswith((".dll", ".exe", ".dll.so"))
    return payload(data) is not None


def manifest_names(text: str) -> Dict[Tuple[int, int], str]:
    """(store id, index in store) -> assembly name, from the
    assemblies.manifest beside version 1 stores, which hold no names."""
    out = {}
    for line in text.splitlines():
        parts = line.split(None, 4)
        if len(parts) == 5 and parts[0].startswith("0x") and \
                parts[2].isdigit() and parts[3].isdigit():
            out[int(parts[2]), int(parts[3])] = parts[4].strip()
    return out


def store_entries(data: bytes, names: Dict[Tuple[int, int], str]
                  ) -> List[Tuple[str, bytes]]:
    """(name, image) for each assembly of a store; the name is "" when the
    store does not give it. Raises ValueError on a layout not known here."""
    try:
        magic, version, count, _n, last = struct.unpack_from("<4s4I", data)
        if magic != STORE_MAGIC:
            raise ValueError("not an assembly store")
        # above the version: the ABI and a 64-bit flag
        number = version & 0xFFFF
        labels = []
        if number == 1:             # last = this store's id
            table, size, at = 20, 24, 0
        elif number in (2, 3):      # last = size of the hash index
            table, size, at = 20 + last, 28, 4
        else:
            raise ValueError("assembly store version %d is not supported"
                             % number)
        # before anything is sized by count: a forged one is 4 billion
        if table + size * count > len(data):
            raise ValueError("assembly store is truncated")
        if number == 1:
            labels = [names.get((last, i), "") for i in range(count)]
        else:
            pos = table + size * count
            for _ in range(count):
                length, = struct.unpack_from("<I", data, pos)
                if pos + 4 + length > len(data):
                    raise ValueError("assembly store is truncated")
                labels.append(data[pos + 4:pos + 4 + length].decode(
                    "utf-8", "replace"))
                pos += 4 + length
        out = []
        for i in range(count):
            off, length = struct.unpack_from("<2I", data, table + size * i + at)
            if off + length > len(data):
                raise ValueError("assembly store is truncated")
            if length:              # 0: listed, but not in this store
                out.append((labels[i], data[off:off + length]))
        return out
    except (struct.error, OverflowError) as exc:
        raise ValueError("assembly store is truncated") from exc


# ------------------------------------------------------------ compression

def lz4_block(src: bytes, size: int) -> bytes:
    """Decode one LZ4 block of a known decoded size."""
    out = bytearray()
    i, end = 0, len(src)
    try:
        while i < end:
            token = src[i]
            i += 1
            run = token >> 4
            if run == 15:
                more = 255
                while more == 255:
                    more = src[i]
                    i += 1
                    run += more
            out += src[i:i + run]
            i += run
            if i >= end:            # the last sequence is literals only
                break
            back = src[i] | src[i + 1] << 8
            i += 2
            run = (token & 15) + 4
            if run == 19:
                more = 255
                while more == 255:
                    more = src[i]
                    i += 1
                    run += more
            if not 0 < back <= len(out) or len(out) + run > size:
                raise ValueError("corrupt LZ4 data")
            start = len(out) - back
            if back >= run:
                out += out[start:start + run]
            else:                   # the match overlaps what it writes
                out += (out[start:] * (run // back + 1))[:run]
    except IndexError as exc:
        raise ValueError("corrupt LZ4 data") from exc
    if len(out) != size:
        raise ValueError("corrupt LZ4 data")
    return bytes(out)


def _decoded_size(raw: bytes) -> int:
    if raw[:4] in (LZ4_MAGIC, ZSTD_MAGIC) and len(raw) >= 12:
        return struct.unpack_from("<I", raw, 8)[0]
    return len(raw)


def decompress(raw: bytes) -> bytes:
    """The PE image behind an XALZ/XAZS header; other data unchanged."""
    if raw[:4] not in (LZ4_MAGIC, ZSTD_MAGIC):
        return raw
    if len(raw) < 12:
        raise ValueError("compressed assembly is truncated")
    size = _decoded_size(raw)
    if size > MAX_ASSEMBLY_SIZE:
        raise ValueError("assembly expands to more than 256 MiB")
    if raw[:4] == LZ4_MAGIC:
        return lz4_block(raw[12:], size)
    try:
        from compression import zstd
    except ImportError:
        raise ValueError("Zstandard-compressed assembly: reading it needs "
                         "Python 3.14 or later") from None
    try:
        out = zstd.ZstdDecompressor().decompress(raw[12:], max_length=size + 1)
    except zstd.ZstdError as exc:
        raise ValueError("corrupt Zstandard data") from exc
    if len(out) != size:
        raise ValueError("corrupt Zstandard data")
    return out


# --------------------------------------------------------------- metadata

def _streams(pe: bytes) -> Dict[str, bytes]:
    """The metadata streams of a PE image (ECMA-335 II.24-25). Raises
    NotDotNet for a native program, ValueError for a damaged file."""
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

        def offset(rva: int) -> int:
            for i in range(sections):
                vsize, start, rsize, raw = struct.unpack_from(
                    "<4I", pe, opt + opt_size + 40 * i + 8)
                if start <= rva < start + max(vsize, rsize):
                    return rva - start + raw
            raise ValueError("not a readable .NET assembly")

        root = offset(struct.unpack_from("<I", pe, offset(cli) + 8)[0])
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


def _module_name(streams: Dict[str, bytes]) -> str:
    """The file name an assembly was compiled as (Module table, row 1)."""
    tables = streams.get("#~") or streams.get("#-") or b""
    names = streams.get("#Strings", b"")
    try:
        wide = tables[6] & 1
        rows = bin(struct.unpack_from("<Q", tables, 8)[0]).count("1")
        at, = struct.unpack_from("<I" if wide else "<H", tables,
                                 24 + 4 * rows + 2)
        return names[at:names.index(b"\0", at)].decode("utf-8", "replace")
    except _BAD:
        return ""


def _user_strings(heap: bytes) -> List[str]:
    """Every literal the C# code loads (`ldstr`), from the #US heap: blobs
    of UTF-16 with a compressed length and one trailing flag byte."""
    out, pos, end = [], 1, len(heap)
    while pos < end:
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


def read_assembly(pe: bytes) -> Tuple[str, List[str]]:
    """(module name, string literals) of an assembly, or ValueError."""
    streams = _streams(pe)
    return _module_name(streams), _user_strings(streams.get("#US", b""))


def is_framework(name: str) -> bool:
    """Whether a file or assembly name is one of .NET's own libraries."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    if base.startswith("lib_") and base.endswith(".so"):
        base = base[4:-3]
    return bool(_FRAMEWORK.match(re.sub(r"(?i)\.(?:dll|exe)$", "", base)))


# ------------------------------------------------------------------- scan

def _entries(name: str, data: bytes, files) -> List[Tuple[str, bytes]]:
    """(assembly name or "", image) for each assembly in a file."""
    if data[:4] != STORE_MAGIC:
        return [("", data)]
    folder = name.replace("\\", "/").rpartition("/")[0]
    manifest = files.get((folder + "/" if folder else "") +
                         "assemblies.manifest", b"")
    return store_entries(data, manifest_names(
        manifest.decode("utf-8", "replace")))


def scan(containers, files, scanner_, findings, coverage) -> List[str]:
    """Scan the string literals of every assembly that is not .NET's own.
    containers: the (name, data) pairs is_container() accepted. Returns the
    strings read, for the report's evidence checks."""
    seen: Dict[str, Set[str]] = {}
    images: Set[bytes] = set()
    everything: List[str] = []
    total = 0
    for name, data in containers:
        inner = payload(data)
        data = data if inner is None else inner
        if data[:4] not in (STORE_MAGIC, LZ4_MAGIC, ZSTD_MAGIC) and \
                data[:2] != b"MZ":
            # another stub library: runtime settings, debug symbols
            scanner_.scan_strings(native.extract_strings(data), name, findings,
                                  kind="dex")
            continue
        if is_framework(name):
            continue
        try:
            entries = _entries(name, data, files)
        except ValueError as exc:
            coverage.degrade(name, "%s; scanned raw strings instead" % exc)
            scanner_.scan_strings(native.extract_strings(data), name, findings,
                                  kind="dex")
            continue
        in_store = data[:4] == STORE_MAGIC
        for i, (label, raw) in enumerate(entries):
            digest = hashlib.sha256(raw).digest()
            if is_framework(label) or digest in images:
                continue            # or the same assembly for another ABI
            images.add(digest)
            path = "%s/%s" % (name, label or "#%d" % i) if in_store else name
            total += _decoded_size(raw)
            if total > MAX_TOTAL_SIZE:
                coverage.skip(path, UNREADABLE,
                              ".NET assemblies expand to more than 1 GiB")
                continue
            try:
                module, strings = read_assembly(decompress(raw))
            except NotDotNet:
                continue            # Windows code: a phone cannot run it
            except ValueError as exc:
                coverage.skip(path, UNREADABLE, str(exc))
                continue
            if is_framework(module):
                continue
            if in_store and not label and module:
                path = "%s/%s" % (name, module)
            # each ABI has its own copy, trimmed a little differently
            known = seen.setdefault((module or path).lower(), set())
            fresh = [s for s in dict.fromkeys(strings) if s not in known]
            known.update(fresh)
            everything.extend(fresh)
            scanner_.scan_strings(fresh, path, findings, kind="dex")
    return everything
