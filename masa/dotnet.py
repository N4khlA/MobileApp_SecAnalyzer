""".NET assemblies in Xamarin, .NET MAUI and Unity (Mono) apps: the app's
own C# is found here, whatever the app packs it in, and its string literals
are scanned like dex strings, its embedded files (appsettings.json) like any
other file. masa.cil reads the assemblies and checks their code.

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

from . import cil, ilflow, jsbundle, native, scanner
from .coverage import TOO_LARGE, UNREADABLE, human_size, is_media
from .models import Finding

STORE_MAGIC = b"XABA"
LZ4_MAGIC = b"XALZ"
ZSTD_MAGIC = b"XAZS"
MAX_ASSEMBLY_SIZE = 256 * 1024 * 1024
MAX_TOTAL_SIZE = 1024 * 1024 * 1024
MAX_TEXT_SIZE = 8 * 1024 * 1024

# the runtime, the class library, the UI toolkits and Microsoft's own
# packages: never the app's code, and most of what a store holds
_FRAMEWORK = re.compile(
    r"(?i)^(?:System|Microsoft|_Microsoft|Mono|Xamarin|Java\.Interop|mscorlib|"
    r"netstandard|WindowsBase|Unity|UnityEngine|UnityEditor)(?:\.|$)")
# OverflowError: an offset too big for this Python, which no file can hold
_BAD = (struct.error, IndexError, ValueError, OverflowError)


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


# ------------------------------------------------------------------- scan

def is_framework(name: str) -> bool:
    """Whether a file or assembly name is one of .NET's own libraries."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    if base.startswith("lib_") and base.endswith(".so"):
        base = base[4:-3]
    return bool(_FRAMEWORK.match(re.sub(r"(?i)\.(?:dll|exe)$", "", base)))


_RUNTIME_SO = re.compile(
    r"(?:^|/)lib(?:System\.[\w.]*Native[\w.]*|mono(?:sgen|droid|-)[\w.-]*)\.so$")


def is_runtime_library(name: str) -> bool:
    """Whether a native library is .NET's own runtime (libSystem.*.Native.so,
    libmonosgen-2.0.so): its strings are the same in every .NET app."""
    return bool(_RUNTIME_SO.search(name.replace("\\", "/")))


def _entries(name: str, data: bytes, files) -> List[Tuple[str, bytes]]:
    """(assembly name or "", image) for each assembly in a file."""
    if data[:4] != STORE_MAGIC:
        return [("", data)]
    folder = name.replace("\\", "/").rpartition("/")[0]
    manifest = files.get((folder + "/" if folder else "") +
                         "assemblies.manifest", b"")
    return store_entries(data, manifest_names(
        manifest.decode("utf-8", "replace")))


def _scan_resources(asm, path, known, scanner_, findings, coverage
                    ) -> List[str]:
    """Scan the files embedded in an assembly; the text read is returned.
    known: what this assembly already gave in another ABI's copy."""
    texts = []
    for name, data in asm.resources():
        key = "%s %s" % (name, hashlib.sha256(data).hexdigest())
        if key in known or is_media(name):
            continue
        known.add(key)
        where = "%s/%s" % (path, name)
        if name.lower().endswith(".resources"):
            # a compiled .resx: mostly UI text, like an APK's resources.arsc
            strings = native.extract_strings(data)
            texts.extend(strings)
            scanner_.scan_strings(strings, where, findings, kind="resource")
        elif scanner.is_text_ext(name) or b"\0" not in data[:4096]:
            limit = jsbundle.text_limit(name, MAX_TEXT_SIZE)
            if len(data) > limit:
                coverage.skip(where, TOO_LARGE, "%s exceeds the %s text scan "
                              "limit" % (human_size(len(data)),
                                         human_size(limit)))
                continue
            texts.append(scanner.decode_text(data))
            scanner_.scan_text(texts[-1], where, findings)
    return texts


def scan(containers, files, scanner_, findings, coverage, rules) -> List[str]:
    """Scan every assembly that is not .NET's own. containers: the (name,
    data) pairs is_container() accepted; rules: rule id -> rule, for the code
    checks. Returns the text read, for the report's evidence checks."""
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
                asm = cil.Assembly(decompress(raw))
            except cil.NotDotNet:
                continue            # Windows code: a phone cannot run it
            except ValueError as exc:
                coverage.skip(path, UNREADABLE, str(exc))
                continue
            module = asm.name
            if is_framework(module):
                continue
            if in_store and not label and module:
                path = "%s/%s" % (name, module)
            # each ABI has its own copy, trimmed a little differently
            known = seen.setdefault((module or path).lower(), set())
            fresh = [s for s in dict.fromkeys(asm.strings())
                     if s not in known]
            known.update(fresh)
            everything.extend(fresh)
            scanner_.scan_strings(fresh, path, findings, kind="dex")
            try:
                everything.extend(_scan_resources(
                    asm, path, known, scanner_, findings, coverage))
                code = [("NET-004", where, text)
                        for where, text in cil.accept_all_checks(asm)]
                code += cil.weak_crypto(asm)
                code += [("STO-001", where, text)
                         for where, text in cil.preference_secrets(asm)]
                code += [("INP-001", where, text)
                         for where, text in ilflow.sql_from_input(asm)]
                for rid, where, text in code:
                    key = "%s: %s" % (where, text)
                    if rid in rules and key not in known:
                        known.add(key)
                        findings.append(Finding(
                            rules[rid], file=path, snippet=key, match=text,
                            evidence_type="bytecode", extra={"method": where}))
            except ValueError as exc:
                coverage.degrade(path, "%s; string literals only" % exc)
    return everything
