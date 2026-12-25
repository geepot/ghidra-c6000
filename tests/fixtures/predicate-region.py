#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A conditional call whose arguments are set on its predicate in its delay slots, with unrelated work
between them. Usage: IMAGE [be].

f1 loads A0 and calls h(A4, B4) where A0 is nonzero, with 7 and 5 set by [A0] MVKs in the call's delay
slots. MVK 3,A5 between those two MVKs runs either way. Ghidra's decompiler joins two tests of one
predicate only where nothing runs between them, so without C6000 Predicate Regions it tests A0 three
times, and B4 reaches the call through a merge with f1's incoming B4: f1 gets a second parameter it
never has, and the call shows it. C6000 Predicate Regions must move MVK 3,A5 (0x1014) up behind NOP 4
(0x1008), ahead of the first [A0] MVK (0x1010), and f1's C must call h(7,5).

f3 has the same shape, but MV B4,A5 between the MVKs reads the B4 the first one writes, so it must
stay where it is.

f5 (0x1074) has no call: ADD A8,3,A5 (0x1084) stands between two [A0] stores outside any delay slot and must move up
behind the ADD at 0x107c. Its own p-code is then jumped over, and f5's C must have one test of A0.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file below
and --unused_section_elimination=off), no firmware bytes. C6000PredicateRegionTest.java declares f3,
f5 and h; tools/verify.py declares f1 (SetEntry 0x1000).

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x200 }
    SECTIONS { .text > CODE }

Source:

            .global f1, f3, h, f5
            .sect ".text"
            .nocmp
    f1:     STW     .D2T2   B3,*B15--[2]
            LDW     .D1T1   *A4,A0
            NOP             4
      [ A0] B       .S1     h
      [ A0] MVK     .S2     5,B4
            MVK     .L1     3,A5
      [ A0] MVK     .L1     7,A4
            ADDKPC  .S2     r1,B3,1
    r1:     ADD     .L1     A5,A4,A4
            LDW     .D2T2   *++B15[2],B3
            NOP             4
            B       .S2     B3
            NOP             5
    f3:     STW     .D2T2   B3,*B15--[2]
            LDW     .D1T1   *A4,A0
            NOP             4
      [ A0] B       .S1     h
      [ A0] MVK     .S2     5,B4
            MV      .L1X    B4,A5
      [ A0] MVK     .L1     7,A4
            ADDKPC  .S2     r3,B3,1
    r3:     ADD     .L1     A5,A4,A4
            LDW     .D2T2   *++B15[2],B3
            NOP             4
            B       .S2     B3
            NOP             5
    h:      B       .S2     B3
            ADD     .L1X    A4,B4,A4
            NOP             4
    f5:     LDW     .D1T1   *A4,A0
            NOP             4
            ADD     .L1     A6,A8,A8
      [ A0] STW     .D1T1   A6,*A4[1]
            ADD     .L1     A8,3,A5
      [ A0] STW     .D1T1   A8,*A4[2]
            STW     .D1T1   A5,*A4[3]
            B       .S2     B3
            NOP             5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00100264, 0x00006000, 0xC0000D10, 0xC20002AA, 0x028CA358, 0xC21CA358, 0x01882162,
    0x0210A078, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x01BC54F6, 0x00100264, 0x00006000,
    0xC0000510, 0xC20002AA, 0x02901FD8, 0xC21CA358, 0x01852162, 0x0210A078, 0x01BC52E6, 0x00006000,
    0x000C0362, 0x00008000, 0x000C0362, 0x02109078, 0x00006000, 0x00100264, 0x00006000, 0x0420C078,
    0xC3102274, 0x02A06058, 0xC4104274, 0x02906274, 0x000C0362, 0x00008000, 0x00000000, 0x00000000,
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
