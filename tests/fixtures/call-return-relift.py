#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A nest lifted with its call as a jump, and lifted again once the callee is a function. Usage: IMAGE [be].

f: [!A0] B fz, [A0] B s in its window, and [A0] BNOP fz,1 in both windows, on an A0 that MVK has cleared where s
was called; ADDKPC sets B3 = fr (1024). Where A4 is 1, s runs and returns to fr, whose STW stores its result
(SPRUFE8B 3.6, 4.2.6; SPRAB89B 3.1). s (1060) saves B3 through a copy of B15 in A3, which the walk of a callee does
not follow, so nothing shows that s comes back while its code is f's, and f's branch is lifted as a jump first.
h lies between the two, so f's landing makes s a function, and then the branch is a call that returns to fr. The
second lifting replaces the first one's landings and the tail-call override made of its jump.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, compressed, linked at 0x1000; checked with TI dis6x), no
firmware bytes. The shape is one a compiled firmware image has.

WORDS are the linked image's 32-bit words from 0x1000. A word that holds two 16-bit slots runs the one in its low
half first in either byte order (SPRUFE8B 3.10.2.3).
Source:

                .global f, h
                .sect ".text"
    f:          STW     .D2T2   B3,*B15--[2]
                CMPEQ   .L1     1,A4,A0
                MV      .L1     A0,A1
         [!A0]  B       .S2     fz
         [A0]   B       .S2     s
                NOP             1
         [A1]   MVK     .L1     0,A0
         [A0]   BNOP    .S1     fz,1
                ADDKPC  .S2     fr,B3,0
    fr:         STW     .D2T1   A4,*B14[0]
                NOP             1
    fz:         LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  32
    h:          MVK     .S1     7,A4
                B       .S2     B3
                NOP             5
                .align  32
    s:          MV      .L1X    B15,A3
                NOP             1
                STW     .D1T2   B3,*A3
                SUB     .L2     B15,8,B15
                CALLP   .S2     h,B3
                ADD     .L2     B15,8,B15
                LDW     .D2T2   *B15,B3
                NOP             4
                B       .S2     B3
                NOP             5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x222631F7, 0x00800FD8, 0xD0000592, 0xC0000C12, 0x00000000, 0x8000A358, 0xC0162120, 0xE0200000,
    0x01810162, 0x023802F4, 0x00000000, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000,
    0x01EFE212, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0200000,
    0x0C6E7786, 0x018C0276, 0x07BF005A, 0x1FFFFC12, 0x07BD005A, 0x6C6E9C3D, 0x8C6E01EF, 0xEC200000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
