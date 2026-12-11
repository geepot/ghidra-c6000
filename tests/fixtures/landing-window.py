#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A return latched behind another branch lands at the end of its window, and code no flow reaches
follows it: no function may run on into that code. Usage: IMAGE [be].

f's [A1] B to x issues at cycle 0 and its return, B B3, in the B's third delay slot (SPRUFE8B 4.2.6,
p. 594 and Table 4-11: five delay slots between a branch and its target code; B p. 151). C6000 Nested
Branch Lifting latches the return: it lands at f's NOP 4, the last instruction of its window, whose
p-code then returns (or goes to x where the first branch was taken). That instruction issues no
branch, so no delay window follows it. C6000NestedLiftAnalyzer.fromEntry took the listing's flow
(a jump) for the instruction's own and added the five words behind it as a window: dead, with
nothing jumping there, went into f's body and stayed in no function's notes. other, a function of
its own, also jumps to x.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file below
and --unused_section_elimination=off), no firmware bytes. C6000LandingWindowTest.java prepare makes f
and other functions with no name (SourceType.DEFAULT), as the loader's analysis makes them.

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
    f:      MV      .L1X    B4,A1
      [ A1] B       .S1     x
            NOP             2
            B       .S2     B3
            ADD     .L1     A4,1,A4
            NOP             4
    dead:   ADDK    .S1     0x300,A4
    x:      ADDK    .S1     0x10,A4
            ADDK    .S1     0x20,A4
            ADDK    .S1     0x40,A4
            ADDK    .S1     0x1000,A4
            B       .S2     B3
            NOP             5
    other:  B       .S1     x
            NOP             5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00901FD8, 0x80000390, 0x00002000, 0x000C0362, 0x02102058, 0x00006000, 0x02018050, 0x02000850,
    0x02001050, 0x02002050, 0x02080050, 0x000C0362, 0x00008000, 0x0FFFFF90, 0x00008000, 0x00000000,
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
