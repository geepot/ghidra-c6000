#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Predicate drops, and drops with predicate regions: the predicate-region image. Usage: IMAGE [be].

f1 loads A0 and calls h(A4, B4) where A0 is nonzero, with 7 and 5 set by [A0] MVKs in the call's delay
slots. Where A0 is zero, f1 adds A5 to A4 and returns: nothing reads B4 before the return, which leaves
it to the caller (it is not callee-saved), so C6000 Predicate Drops must drop the predicate of
[A0] MVK 5,B4 (0x1010); A4 is read by the ADD, so [A0] MVK 7,A4 (0x1018) keeps its predicate. B4 is
then 5 on both paths, so C6000 Predicate Regions has nothing between two tests of A0 to move but
ADDKPC (the call's test comes last): NOP 4 (0x1008) is the anchor for that one instruction, and
MVK 3,A5 (0x1014) stays. f1's C must call h(7,5) and have at most one parameter.

In f3, MV B4,A5 in the same window reads the B4 that [A0] MVK 5,B4 (0x1044) writes, also where A0 is
zero, so that predicate stays; so does that of [A0] MVK 7,A4 (0x104c).

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress), no firmware bytes; the words and
the linker command file are those of predicate-region.py. C6000PredicateDropTest.java declares f1, f3
and h with "prepare".

Source:

            .global f1, f3, h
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
            NOP             4"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00100264, 0x00006000, 0xC0000D10, 0xC20002AA, 0x028CA358, 0xC21CA358, 0x01882162,
    0x0210A078, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x01BC54F6, 0x00100264, 0x00006000,
    0xC0000510, 0xC20002AA, 0x02901FD8, 0xC21CA358, 0x01852162, 0x0210A078, 0x01BC52E6, 0x00006000,
    0x000C0362, 0x00008000, 0x000C0362, 0x02109078, 0x00006000, 0x00000000, 0x00000000, 0x00000000,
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
