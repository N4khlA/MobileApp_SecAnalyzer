"""The few ARM64 instructions masa reads: calls, address formation and the
instructions that move values (immediates, register moves, loads, stores).

Each decoder takes one little-endian instruction word and returns None when
the word is not that instruction.
"""

from typing import Optional, Tuple


def bl_target(word: int, pc: int) -> Optional[int]:
    """Target of `bl imm26`."""
    if word & 0xFC000000 != 0x94000000:
        return None
    imm = word & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    return pc + imm * 4


def adrp(word: int, pc: int) -> Optional[Tuple[int, int]]:
    """`adrp xd, page`: (d, page address)."""
    if word & 0x9F000000 != 0x90000000:
        return None
    imm = ((word >> 29) & 3) | ((word >> 5) & 0x7FFFF) << 2
    if imm & 0x100000:
        imm -= 0x200000
    return word & 31, (pc & ~0xFFF) + (imm << 12)


def add_imm(word: int) -> Optional[Tuple[int, int, int]]:
    """`add xd, xn, #imm12{, lsl #12}` (64-bit): (d, n, imm)."""
    if word & 0xFF800000 != 0x91000000:
        return None
    imm = (word >> 10) & 0xFFF
    if word & 0x00400000:
        imm <<= 12
    return word & 31, (word >> 5) & 31, imm


def ldr_imm64(word: int) -> Optional[Tuple[int, int, int]]:
    """`ldr xt, [xn, #off]` (64-bit, unsigned offset): (t, n, byte offset)."""
    if word & 0xFFC00000 != 0xF9400000:
        return None
    return word & 31, (word >> 5) & 31, ((word >> 10) & 0xFFF) * 8


def _signed(v: int, bits: int) -> int:
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def adr(word: int, pc: int) -> Optional[Tuple[int, int]]:
    """`adr xd, label`: (d, address)."""
    if word & 0x9F000000 != 0x10000000:
        return None
    imm = _signed(((word >> 29) & 3) | ((word >> 5) & 0x7FFFF) << 2, 21)
    return word & 31, pc + imm


def b_target(word: int, pc: int) -> Optional[int]:
    """Target of the unconditional `b imm26`."""
    if word & 0xFC000000 != 0x14000000:
        return None
    return pc + _signed(word & 0x3FFFFFF, 26) * 4


def cond_target(word: int, pc: int) -> Optional[int]:
    """Target of `b.cond`, `cbz`/`cbnz` (imm19) or `tbz`/`tbnz` (imm14)."""
    if word & 0xFF000010 == 0x54000000 or word & 0x7E000000 == 0x34000000:
        return pc + _signed((word >> 5) & 0x7FFFF, 19) * 4
    if word & 0x7E000000 == 0x36000000:
        return pc + _signed((word >> 5) & 0x3FFF, 14) * 4
    return None


_BRANCH_REG = {0xD63F0000: "blr", 0xD61F0000: "br", 0xD65F0000: "ret"}


def branch_reg(word: int) -> Optional[Tuple[str, int]]:
    """`blr xn`, `br xn` or `ret xn`: (kind, n)."""
    kind = _BRANCH_REG.get(word & 0xFFFFFC1F)
    return (kind, (word >> 5) & 31) if kind else None


_MOV_WIDE = {0x92800000: "n", 0xD2800000: "z", 0xF2800000: "k"}


def mov_wide(word: int) -> Optional[Tuple[int, str, int, int]]:
    """64-bit `movz`/`movk`/`movn xd, #imm16, lsl #shift`:
    (d, "z"|"k"|"n", imm16, shift)."""
    kind = _MOV_WIDE.get(word & 0xFF800000)
    if kind is None:
        return None
    return word & 31, kind, (word >> 5) & 0xFFFF, ((word >> 21) & 3) * 16


def mov_reg(word: int) -> Optional[Tuple[int, int]]:
    """`mov xd, xm` (`orr xd, xzr, xm`) or `mov` to or from sp
    (`add xd, xn, #0`): (d, source). In the add form 31 means sp."""
    if word & 0xFFE0FFE0 == 0xAA0003E0:
        m = (word >> 16) & 31
        return None if m == 31 else (word & 31, m)
    if word & 0xFFFFFC00 == 0x91000000 and 31 in (word & 31, (word >> 5) & 31):
        return word & 31, (word >> 5) & 31
    return None


def _bitmask(n: int, immr: int, imms: int) -> Optional[int]:
    """The 64-bit value of a logical immediate, or None if reserved."""
    combined = (n << 6) | (~imms & 0x3F)
    if combined == 0:
        return None
    length = combined.bit_length() - 1
    size = 1 << length
    levels = size - 1
    s, r = imms & levels, immr & levels
    if s == levels:
        return None
    elem = (1 << (s + 1)) - 1
    if r:
        elem = ((elem >> r) | (elem << (size - r))) & ((1 << size) - 1)
    value = 0
    for i in range(0, 64, size):
        value |= elem << i
    return value


def orr_imm(word: int) -> Optional[Tuple[int, int, int]]:
    """64-bit `orr xd, xn, #imm` (xn 31 is xzr, so this covers `mov xd,
    #bitmask`): (d, n, imm)."""
    if word & 0xFF800000 != 0xB2000000:
        return None
    value = _bitmask((word >> 22) & 1, (word >> 16) & 63, (word >> 10) & 63)
    if value is None:
        return None
    return word & 31, (word >> 5) & 31, value


def sub_imm(word: int) -> Optional[Tuple[int, int, int]]:
    """`sub xd, xn, #imm12{, lsl #12}` (64-bit): (d, n, imm)."""
    if word & 0xFF800000 != 0xD1000000:
        return None
    imm = (word >> 10) & 0xFFF
    if word & 0x00400000:
        imm <<= 12
    return word & 31, (word >> 5) & 31, imm


def mem64(word: int) -> Optional[Tuple[str, Tuple[int, ...], int, int, str]]:
    """64-bit loads and stores of general registers: (op, registers, base,
    offset, mode), op "str"|"ldr"|"stp"|"ldp", mode "offset"|"pre"|"post".
    For post-index the offset is the write-back amount."""
    rt, rn = word & 31, (word >> 5) & 31
    top = word & 0xFFC00000
    if top in (0xF9000000, 0xF9400000):
        op = "str" if top == 0xF9000000 else "ldr"
        return op, (rt,), rn, ((word >> 10) & 0xFFF) * 8, "offset"
    if word & 0xFFA00000 == 0xF8000000:            # unscaled, pre, post
        mode = {0: "offset", 1: "post", 3: "pre"}.get((word >> 10) & 3)
        if mode is None:
            return None
        op = "ldr" if word & 0x00400000 else "str"
        return op, (rt,), rn, _signed((word >> 12) & 0x1FF, 9), mode
    pair = {0xA9000000: ("stp", "offset"), 0xA9400000: ("ldp", "offset"),
            0xA9800000: ("stp", "pre"), 0xA9C00000: ("ldp", "pre"),
            0xA8800000: ("stp", "post"), 0xA8C00000: ("ldp", "post")}.get(top)
    if pair is None:
        return None
    off = _signed((word >> 15) & 0x7F, 7) * 8
    return pair[0], (rt, (word >> 10) & 31), rn, off, pair[1]


def add_reg(word: int) -> Optional[Tuple[int, int, int]]:
    """`add xd, xn, xm` (64-bit, no shift): (d, n, m)."""
    if word & 0xFFE0FC00 != 0x8B000000:
        return None
    return word & 31, (word >> 5) & 31, (word >> 16) & 31


def mem32(word: int) -> Optional[Tuple[str, Tuple[int, ...], int, int, str]]:
    """32-bit loads and stores of general registers (w), as mem64 gives
    them; sign-extending loads and pairs aside."""
    rt, rn = word & 31, (word >> 5) & 31
    top = word & 0xFFC00000
    if top in (0xB9000000, 0xB9400000):
        op = "str" if top == 0xB9000000 else "ldr"
        return op, (rt,), rn, ((word >> 10) & 0xFFF) * 4, "offset"
    if word & 0xFFA00000 == 0xB8000000:            # unscaled, pre, post
        mode = {0: "offset", 1: "post", 3: "pre"}.get((word >> 10) & 3)
        if mode is None:
            return None
        op = "ldr" if word & 0x00400000 else "str"
        return op, (rt,), rn, _signed((word >> 12) & 0x1FF, 9), mode
    return None


_MOV_WIDE32 = {0x12800000: "n", 0x52800000: "z", 0x72800000: "k"}


def mov_wide32(word: int) -> Optional[Tuple[int, str, int, int]]:
    """32-bit `movz`/`movk`/`movn wd, #imm16, lsl #shift` (the result is
    zero-extended into xd): (d, "z"|"k"|"n", imm16, shift)."""
    kind = _MOV_WIDE32.get(word & 0xFFC00000)
    if kind is None:
        return None
    return word & 31, kind, (word >> 5) & 0xFFFF, ((word >> 21) & 1) * 16
