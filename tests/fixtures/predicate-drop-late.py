#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Predicate drops against prototypes set during analysis. Usage: IMAGE [be].

f loads A0, sets B4 = 5 where A0 is nonzero (0x100c) and calls g with A4 = 7. g uses only A4, so
C6000 Prototypes gives it one parameter; until then a call reads every argument register. Where A0 is
zero the old B4 goes to g, which does not read it, and then to f's return, which does not either:
C6000 Predicate Drops must drop the predicate of [A0] MVK 5,B4 (c_drop at 0x100c) once g's prototype
is set. f2 is f calling g2, which reads B4 (ADD A4,B4,A4): its [A0] MVK 5,B4 (0x104c) keeps its
predicate.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file below
and --unused_section_elimination=off), no firmware bytes. C6000PredicateDropTest.java "prepare-late"
declares f and f2; "late" checks.

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x200 }
    SECTIONS { .text > CODE }

Source:

            .global f, f2, g, g2
            .sect ".text"
            .nocmp
    f:      STW     .D2T2   B3,*B15--[2]
            LDW     .D1T1   *A4,A0
            NOP             4
      [ A0] MVK     .S2     5,B4
            MVK     .S1     7,A4
            CALLP   .S2     g,B3
            LDW     .D2T2   *++B15[2],B3
            NOP             4
            B       .S2     B3
            NOP             5
            .align  64
    f2:     STW     .D2T2   B3,*B15--[2]
            LDW     .D1T1   *A4,A0
            NOP             4
      [ A0] MVK     .S2     5,B4
            MVK     .S1     7,A4
            CALLP   .S2     g2,B3
            LDW     .D2T2   *++B15[2],B3
            NOP             4
            B       .S2     B3
            NOP             5
            .align  64
    g:      B       .S2     B3
            ADD     .L1     1,A4,A4
            NOP             4
            .align  32
    g2:     B       .S2     B3
            ADD     .L1X    A4,B4,A4
            NOP             4"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00100264, 0x00006000, 0xC20002AA, 0x020003A8, 0x10001012, 0x01BC52E6, 0x00006000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00100264, 0x00006000, 0xC20002AA, 0x020003A8, 0x10000C12, 0x01BC52E6, 0x00006000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x02102058, 0x00006000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x02109078, 0x00006000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
