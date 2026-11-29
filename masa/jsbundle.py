"""React Native bundles: plain JavaScript (scanned as source) or Hermes
bytecode, whose string table is read here and scanned like dex strings."""

import re
import struct
from typing import List, Optional

from . import native

HERMES_MAGIC = bytes.fromhex("c61fbc03c103191f")  # 0x1F1903C103BC1FC6, LE
# minified JS is legitimately big, so scripts get a larger limit than text
MAX_SCRIPT_SIZE = 64 * 1024 * 1024
_SCRIPT_EXTS = (".js", ".bundle", ".jsbundle")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def is_script(name: str) -> bool:
    return name.lower().endswith(_SCRIPT_EXTS)


def text_limit(name: str, default: int) -> int:
    return max(default, MAX_SCRIPT_SIZE) if is_script(name) else default


def is_paired_map(name: str, files) -> bool:
    """A source map whose generated file ships beside it: its code is
    scanned there, and its comments and license headers are only noise."""
    return name.lower().endswith(".map") and name[:-4] in files


def is_hermes(data: bytes) -> bool:
    return data[:8] == HERMES_MAGIC


def _align(n: int) -> int:
    return (n + 3) & ~3


def hermes_strings(data: bytes) -> Optional[List[str]]:
    """The string table of a Hermes bytecode file, or None when the layout
    is not the one expected (then the caller falls back to raw strings).

    Header fields up to stringStorageSize sit at the same offsets on both
    Hermes branches (BytecodeFileFormat.h); after the 128-byte header come,
    each 4-aligned: function headers, string kinds, identifier hashes, the
    small string table, the overflow table, then the string storage.
    Function headers are 16 bytes on main and 12 on static_h, so both are
    tried and the one whose table decodes cleanly wins."""
    if len(data) < 128 or not is_hermes(data):
        return None
    head = struct.unpack_from("<8I", data, 32)
    if head[0] > len(data):
        return None
    for size in (16, 12):
        out = _string_table(data, head, size)
        if out is not None:
            return out
    return None


def _string_table(data, head, func_header_size):
    (file_len, _glob, n_funcs, n_kinds, n_idents, n_strings, n_overflow,
     storage_size) = head
    off = _align(128 + func_header_size * n_funcs) + 4 * n_kinds
    small = _align(_align(off) + 4 * n_idents)
    overflow = _align(small + 4 * n_strings)
    storage = _align(overflow + 8 * n_overflow)
    if storage + storage_size > file_len:
        return None
    out, odd = [], 0
    for i in range(n_strings):
        entry, = struct.unpack_from("<I", data, small + 4 * i)
        utf16, start, length = entry & 1, (entry >> 1) & 0x7FFFFF, entry >> 24
        if length == 255:  # too long or too far for 23+8 bits
            if start >= n_overflow:
                return None
            start, length = struct.unpack_from("<2I", data, overflow + 8 * start)
        size = length * 2 if utf16 else length
        if start + size > storage_size:
            return None
        raw = data[storage + start:storage + start + size]
        if utf16:
            out.append(raw.decode("utf-16-le", "replace"))
        else:
            out.append(raw.decode("latin-1"))
            odd += bool(_CONTROL.search(out[-1]))
    # a misread table points into the wrong bytes: control characters
    return out if odd * 10 <= len(out) else None


def scan_hermes(name, blob, scanner_, findings, coverage) -> None:
    strings = hermes_strings(blob)
    if strings is None:
        strings = native.extract_strings(blob)
        coverage.degrade(name, "Hermes bytecode with an unexpected layout; "
                               "scanned raw strings instead")
    else:
        coverage.degrade(name, "React Native Hermes bytecode: string table "
                               "scanned, code not analysed")
    # compiled bytecode strings, scoped like dex (no native-only rules)
    scanner_.scan_strings(strings, name, findings, kind="dex")
