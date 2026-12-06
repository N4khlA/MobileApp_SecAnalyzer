"""The few ARM64 instructions masa reads: calls and address formation.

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
    """`add xd, xn, #imm12` (64-bit, unshifted): (d, n, imm)."""
    if word & 0xFFC00000 != 0x91000000:
        return None
    return word & 31, (word >> 5) & 31, (word >> 10) & 0xFFF


def ldr_imm64(word: int) -> Optional[Tuple[int, int, int]]:
    """`ldr xt, [xn, #off]` (64-bit, unsigned offset): (t, n, byte offset)."""
    if word & 0xFFC00000 != 0xF9400000:
        return None
    return word & 31, (word >> 5) & 31, ((word >> 10) & 0xFFF) * 8
