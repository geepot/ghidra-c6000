#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An implied guard's shape in the packet of a software loop's SPLOOP. Usage: IMAGE [be].

gl loads a word into A0. Where A0 != 0 it sets A1 = 0, elsewhere A1 = (0 < A6), and [A1] STW, in the packet of an
SPLOOPD, stores A6. As in implied-guard.py the store's predicate implies A0 == 0. But C6000 Software Loops has moved the
SPMASKed MVK 7,B6 of the loop's first pass behind the last instruction of that packet, the store, and a guard would jump
past it as well: B6 would not be set where A0 != 0. The store must get no guard, and gl's C must use the 7 on every path.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000 with
--unused_section_elimination=off), no firmware bytes. C6000ImpliedGuardTest.java checks it with "loop". Source:

                .global gl
                .sect ".text"
                .nocmp
    gl:         MVC     .S2     B4,ILC
                LDW     .D1T1   *A4,A0
                MV      .L2X    A8,B5
                NOP             4
          [ A0] MVK     .S1     0,A1
    ||    [!A0] CMPLT   .L1     0,A6,A1
                SPLOOPD 1
    ||    [ A1] STW     .D1T1   A6,*A4[1]
                SPMASK  S2
    ||          MVK     .S2     7,B6
                NOP             2
                NOP             1
                SPKERNEL 0,0
    ||          ADD     .L2     B5,B6,B5
                NOP             5
                B       .S2     B3
                MV      .L1X    B5,A4
                NOP             4
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x069003A2, 0x00100264, 0x02A01FDA, 0x00006000, 0xC0800029, 0xD0980AD8, 0x0003A001, 0x83102274,
    0x00230001, 0x030003AA, 0x00002000, 0x00000000, 0x00034001, 0x0298A07A, 0x00008000, 0x000C0362,
    0x02141FD8, 0x00006000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
