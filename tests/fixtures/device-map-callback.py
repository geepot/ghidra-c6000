#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Device map: a callback whose first word reads as a megamodule address stays code. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. Register addresses from SPRUFK5A
(INTMUX1, PDCCMD; 0183 0000h holds none of its registers); MVK, MVKH, ADDKPC, B, NOP, the 16-bit
MVK and MV and the fetch packet header from SPRUFE8B. No compiler output.

  1000 main      A3 = INTMUX1, B4 = PDCCMD       the megamodule: Auto makes its block
                 A4 = 1100h ; B 1300h ; ADDKPC    register(caller)
        1020     B B3 ; NOP 5
  1100 caller    MVK 3,A4 ; MV A0,A4 (16-bit)     a header-based packet
                 A4 = 1200h ; B 1300h ; ADDKPC    register(callback)
        1120     B B3 ; NOP 5
  1200 callback  MVK 600h,A3                      the word 0183 0028h
                 MVK 3,A4 ; MV A0,A4 (16-bit) ; B B3 ; NOP 5
  1300 register  B B3 ; NOP 5

Ghidra's Data Reference analyzer takes the address of code it cannot yet decode as a pointer
where the value there is in memory. The caller and the callback sit in header-based packets,
which it does not decode before analysis, so the caller is found only by C6000 Code Pointers,
after the device map; the callback's address is then checked with the megamodule block in place.
Its first word, MVK 600h,A3, read as a value is 0183 0028h: in the block, at no register. Without
the block the callback is a function; the device map must not leave it a pointer into the block.
"""

from pathlib import Path
import struct
import sys
import compact_order

compact_order.big_endian_on_exit()

B_B3, NOP5 = 0x000C0362, 0x00008000
PAIR = (0x6626, 0x8046)  # MVK.L1 3,A4 ; MV.L1 A0,A4 (16-bit)
MAIN, CALLER, CALLBACK, REGISTER, VARIABLE = 0x1000, 0x1100, 0x1200, 0x1300, 0x1400


def load(reg, value, side=0):
    """MVK (low half) and MVKH (high half) of value into a register: two words."""
    return [(reg << 23) | ((value & 0xFFFF) << 7) | 0x28 | (side << 1),
            (reg << 23) | (((value >> 16) & 0xFFFF) << 7) | 0x68 | (side << 1)]


def b_s1(at, target):
    """B.S1 to target, relative to the fetch packet holding at."""
    return 0x10 | ((((target - (at & ~31)) >> 2) & 0x1FFFFF) << 7)


def addkpc(at, ret, count):
    """ADDKPC.S2 ret,B3,count, relative to the fetch packet holding at."""
    return 0x162 | (((ret - (at & ~31)) >> 2) << 16) | (count << 13) | (3 << 23)


def call(at, value, ret):
    """A4 = value, then a call to register returning to ret: four words from at."""
    return load(4, value) + [b_s1(at + 8, REGISTER), addkpc(at + 12, ret, 4)]


def build(passed, extra):
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    words, halves = {}, {}
    # main: the megamodule's evidence, then register(caller).
    code = load(3, 0x01800104) + load(4, 0x01810000, 1)
    code += call(MAIN + 4 * len(code), CALLER, 0x1020)
    words.update({MAIN + 4 * i: w for i, w in enumerate(code)})
    words.update({0x1020: B_B3, 0x1024: NOP5})
    # caller: a compact pair, then register(passed); a header-based packet.
    halves[CALLER] = PAIR
    words.update({CALLER + 4 + 4 * i: w for i, w in enumerate(call(CALLER + 4, passed, CALLER + 0x20))})
    words.update({CALLER + 0x1C: 0xE0000000 | 1 << 21, CALLER + 0x20: B_B3, CALLER + 0x24: NOP5})
    words.update({REGISTER: B_B3, REGISTER + 4: NOP5})
    extra(words, halves)
    image = bytearray(0x500)
    for at, word in words.items():
        struct.pack_into(endian + "I", image, at - MAIN, word)
    for at, pair in halves.items():
        struct.pack_into(endian + "HH", image, at - MAIN, *pair)
    Path(sys.argv[1]).write_bytes(image)


def callback(words, halves):
    # MVK.S1 600h,A3 (0183 0028h); a compact pair; B B3; NOP 5; the header.
    words.update({CALLBACK: (3 << 23) | (0x600 << 7) | 0x28, CALLBACK + 8: B_B3, CALLBACK + 12: NOP5,
                  CALLBACK + 0x1C: 0xE0000000 | 1 << 22})
    halves[CALLBACK + 4] = PAIR


if __name__ == "__main__":
    build(CALLBACK, callback)
