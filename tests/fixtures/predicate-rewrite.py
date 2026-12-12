#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Two branches on one predicate register, rewritten between them: neither may be taken, and the code
behind the second one's landing runs. Usage: IMAGE [be].

f loads a halfword h into A0. The first [!A0] B to t goes when h == 0. In its execute packet
[A0] CMPEQ 2,A0,A0 writes h == 2 to A0 when h != 0, and in the next packet [!A2] MVK 1,A0 writes 1
when h == 0 (A2 holds h); both land before the second [!A0] B to t reads A0 (SPRUFE8B 4.2.1, p. 588:
single-cycle instructions complete in E1). The second branch goes when h is neither 0 nor 2, so with
h == 2 neither goes and f runs on past the second branch's landing, the [A0] EXTU five cycles after it
(SPRUFE8B 4.2.6, p. 594 and Table 4-11; B p. 151): f returns a + 0x77 there, and
t's a + 0x11 otherwise. C6000 Nested Branch Lifting latches both branches; the second's landing must
test its latch.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file below
and --unused_section_elimination=off), no firmware bytes. The shape is the one a compiled firmware image
has. C6000PredicateRewriteTest.java declares f (SetEntry 0x1000 in tools/verify.py).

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
    f:      LDHU    .D1     *+A4[1],A0
            NOP             4
            MV      .S1     A0,A2
            MV      .L2X    A0,B0
    ||[!A0] B       .S2     t
    ||[ A0] CMPEQ   .L1     2,A0,A0
    ||      OR      .D1     0,A0,A1
      [!A2] MVK     .L1     1,A0
    ||[!A1] MVK     .S1     0x52,A3
    ||[!A1] MVK     .L2     1,B5
    ||[!A1] MVK     .D1     2,A5
      [!A0] B       .S1     t
    ||[!A1] ADD     .L1     A3,A4,A6
            ADD     .L2     B4,B13,B4
    ||[!A1] STH     .D1     A5,*A6
      [!A1] STW     .D2     B5,*B4
      [!B0] LDW     .D2     *+B15[0x1d],B4
      [!A0] LDW     .D2     *+B15[0x1d],B4
    ||[ A0] LDHU    .D1     *A4,A5
      [ A0] EXTU    .S1     A14,16,16,A3
            NOP             3
            CMPLT   .L1     A5,A14,A0
            ADDK    .S1     0x77,A4
            B       .S2     B3
            NOP             5
    t:      ADDK    .S1     0x11,A4
            B       .S2     B3
            NOP             5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00102204, 0x00006000, 0x010006A0, 0x00001FDB, 0xD0000C93, 0xC0004A59, 0x008008F0, 0xB004A359,
    0x91802929, 0x9284A35B, 0x92804040, 0xD0000891, 0x93106078, 0x0234807B, 0x92980254, 0x929002F6,
    0x323FA2E6, 0xD23FA2E7, 0xC2900204, 0xC1BA1008, 0x00004000, 0x0038AAF8, 0x02003BD0, 0x000C0362,
    0x00008000, 0x020008D0, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
