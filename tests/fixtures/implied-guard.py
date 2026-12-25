#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A predicate register set under another predicate: the store's predicate implies the other test.
Usage: IMAGE [be].

f loads A0. Where A0 == 0 it loads A11 and sets A1 = (0 < A11); where A0 != 0 it sets A1 = 0. So the
[A1] STW of A11 runs only where A0 == 0, where A11 was loaded. C6000 Implied Guards must give the
store the guard "skip where A0 is nonzero" (c_guard_reg 6, c_guard_nz 1), and f's C must not show the
store with an A11 from f's caller.

The second half has the same shape on B0 and A2, but MVK 1,B0 rewrites B0 before the store, so B0 no
longer tells which write of A2 ran: that store must get no guard.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file below
and --unused_section_elimination=off), no firmware bytes. C6000ImpliedGuardTest.java declares f
(SetEntry 0x1000 in tools/verify.py).

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x100 }
    SECTIONS { .text > CODE }

Source:

            .global f
            .sect ".text"
            .nocmp
    f:      LDW     .D1T1   *A4,A0
            NOP             4
      [!A0] LDW     .D1T1   *+A4[1],A11
            NOP             4
      [ A0] MVK     .S1     0,A1
    ||[!A0] CMPLT   .L1     0,A11,A1
      [ A1] STW     .D1T1   A11,*+A4[2]
            LDW     .D1T2   *+A4[3],B0
            NOP             4
      [!B0] LDW     .D1T1   *+A4[4],A12
            NOP             4
      [ B0] MVK     .S1     0,A2
    ||[!B0] CMPLT   .L1     0,A12,A2
            MVK     .S2     1,B0
      [ A2] STW     .D1T1   A12,*+A4[5]
            B       .S2     B3
            NOP             5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00100264, 0x00006000, 0xD5902264, 0x00006000, 0xC0800029, 0xD0AC0AD8, 0x85904274, 0x00106266,
    0x00006000, 0x36108264, 0x00006000, 0x21000029, 0x31300AD8, 0x000000AA, 0xA610A274, 0x000C0362,
    0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(4 * len(WORDS))
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
