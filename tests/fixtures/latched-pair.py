#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An if/else call as three latched branches on A1 in three cycles in a row. Usage: IMAGE [be].

f loads A0 and copies it to A1: an integer, not a compare, whose result the decompiler joins by
itself. [!A1] B l, [A1] B g1 and [!A1] B g2 issue in a row, so the last two lie in the first one's
window and C6000 Nested Branch Lifting latches all three: each records its predicate in a latch and
lands behind the code it reaches. Where A1 is nonzero f calls g1 with A4 = 1 and B4 = 2; where it is
zero, l runs for two cycles (A4 = 3, B4 = 4) and g2 is entered; both return to r1 (ADDKPC). The
landing of [!A1] B g2 lies behind g1's return and tests its own latch, which holds A1 == 0 as the
first branch's does. Computed apart, the decompiler cannot join the two tests, so it keeps a path
through g1 and then g2, with g1's result as g2's argument. C6000 Branch Pairs must have each later
branch record the latch of the one before it, negated (opposite senses): [A1] B g1 (0x1014) that of
[!A1] B l (0x1010), [!A1] B g2 (0x1018) that of [A1] B g1; c_lcopy 1, c_lcopy_t that latch,
c_lcopy_neg 1. In f's decompiled blocks nothing after the call of g1 may branch two ways.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file below
and --unused_section_elimination=off), no firmware bytes. C6000LatchedPairTest.java declares f, g1
and g2 with "prepare".

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x200 }
    SECTIONS { .text > CODE }

Source:

                .global f, g1, g2
                .sect ".text"
                .nocmp
    f:          STW     .D2T2   B3,*B15--[2]
                LDW     .D1T1   *A4,A0
                NOP             4
                MV      .L1     A0,A1
       [!A1]    B       .S1     l
       [ A1]    B       .S1     g1
       [!A1]    B       .S1     g2
                MVK     .S1     1,A4
    ||          MVK     .S2     2,B4
                ADDKPC  .S2     r1,B3,2
    r1:         LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
    g1:         B       .S2     B3
                MVK     .S1     0,A1
                MVK     .S2     9,B4
                NOP             3
    g2:         B       .S2     B3
                ADD     .L1X    A4,B4,A4
                NOP             4
    l:          MVK     .S1     3,A4
                MVK     .S2     4,B4"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00100264, 0x00006000, 0x00800FD8, 0x90000A90, 0x80000710, 0x90000910, 0x020000A9,
    0x0200012A, 0x01824162, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x000C0362, 0x00800028,
    0x020004AA, 0x00004000, 0x000C0362, 0x02109078, 0x00006000, 0x020001A8, 0x0200022A, 0x00000000,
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
