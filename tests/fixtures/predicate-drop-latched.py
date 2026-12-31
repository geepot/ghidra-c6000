#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Predicate drops across latched branches. Usage: IMAGE [be].

f loads A0, sets B4 = 5 where A0 is nonzero (0x100c), then issues [!A0] B zero and, in that branch's
window, [A0] B use: C6000 Nested Branch Lifting latches both (c_inert_wrap at 0x1010 and 0x1018, their
landings at 0x101c). Where A0 is zero the first branch lands at zero, which writes B4 before anything
reads it: the old B4 is never read there, so C6000 Predicate Drops must drop the predicate of
[A0] MVK 5,B4 (c_drop at 0x100c). The search has to follow the latched branches and their landings to
see this. f2 is f with zero2 reading B4 first (ADD 1,B4,B4): its [A0] MVK 5,B4 (0x104c) keeps its
predicate.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file below
and --unused_section_elimination=off), no firmware bytes. C6000PredicateDropTest.java "prepare-latched"
declares f and f2; "latched" checks.

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x200 }
    SECTIONS { .text > CODE }

Source:

            .global f, f2
            .sect ".text"
            .nocmp
    f:      STW     .D2T2   B3,*B15--[2]
            LDW     .D1T1   *A4,A0
            NOP             4
      [ A0] MVK     .S2     5,B4            ; B4 = 5 where A0 is nonzero: may run either way
      [!A0] B       .S1     zero
            MVK     .S1     7,A4
      [ A0] B       .S1     use             ; in the first branch's window: both are latched
            NOP             5
    zero:   MVK     .S2     1,B4            ; where A0 is zero B4 is written before it is read
    use:    ADD     .L1X    A4,B4,A4
            LDW     .D2T2   *++B15[2],B3
            NOP             4
            B       .S2     B3
            NOP             5
            .align  64
    f2:     STW     .D2T2   B3,*B15--[2]
            LDW     .D1T1   *A4,A0
            NOP             4
      [ A0] MVK     .S2     5,B4            ; keeps its predicate: zero2 reads B4
      [!A0] B       .S1     zero2
            MVK     .S1     7,A4
      [ A0] B       .S1     use2
            NOP             5
    zero2:  ADD     .L2     1,B4,B4         ; where A0 is zero B4 is read first
    use2:   ADD     .L1X    A4,B4,A4
            LDW     .D2T2   *++B15[2],B3
            NOP             4
            B       .S2     B3
            NOP             5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00100264, 0x00006000, 0xC20002AA, 0xD0000410, 0x020003A8, 0xC0000490, 0x00008000,
    0x020000AA, 0x02109078, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00100264, 0x00006000, 0xC20002AA, 0xD0000410, 0x020003A8, 0xC0000490, 0x00008000,
    0x0210205A, 0x02109078, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000,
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
