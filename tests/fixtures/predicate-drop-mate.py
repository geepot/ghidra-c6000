#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An instruction whose result a later member of its packet reads keeps its predicate. Usage: IMAGE [be].

f: [B1] MVK 0x400,A5 || [!B1] CMPEQ 3,A5,A2. The CMPEQ reads A5 as it was before the packet (SPRUFE8B 3.4), A6 >> 8.
Nothing after the packet reads that A5 where B1 is 0, but the C runs the members one after the other, so without its
[B1] the MVK (100c) would give the CMPEQ 0x400 and f would return 0 always. g has the two the other way round, the
CMPEQ first: there the MVK's predicate (1050) goes, as nothing reads the old A5 behind it (control). In h the member
behind [A0] MVK 5,B4 is [A0] B, whose delay slot stores B4: a later packet, so the MVK's predicate (1088) goes too.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes. The shape is
one a compiled firmware image has. C6000PredicateDropTest.java declares f, g and h with "prepare-mate".

Source:

                .global f, g, h
                .sect ".text"
                .nocmp
    f:          CMPEQ   .L2X    1,A4,B1
                SHRU    .S1     A6,8,A5
                MVK     .S1     0,A2
         [B1]   MVK     .S1     0x400,A5
    ||   [!B1]  CMPEQ   .L1     3,A5,A2
         [B1]   STW     .D2T1   A5,*B14[0]
                MV      .L1     A2,A4
                MVK     .S1     0,A5
                BNOP    .S2     B3,5
                .align  32
    g:          CMPEQ   .L2X    1,A4,B1
                SHRU    .S1     A6,8,A5
                MVK     .S1     0,A2
         [!B1]  CMPEQ   .L1     3,A5,A2
    ||   [B1]   MVK     .S1     0x400,A5
         [B1]   STW     .D2T1   A5,*B14[0]
                MV      .L1     A2,A4
                MVK     .S1     0,A5
                BNOP    .S2     B3,5
                .align  32
    h:          MV      .L1     A4,A0
                NOP             1
         [A0]   MVK     .S2     5,B4
    ||   [A0]   B       .S1     hx
         [A0]   STW     .D2T2   B4,*B14[1]
                NOP             4
                MVK     .S1     7,A4
    hx:         BNOP    .S2     B3,5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00903A5A, 0x029909A0, 0x01000028, 0x42820029, 0x51146A58, 0x42B802F4, 0x02080FD8, 0x02800028,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00903A5A, 0x029909A0, 0x01000028, 0x51146A59, 0x42820028, 0x42B802F4, 0x02080FD8, 0x02800028,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00100FD8, 0x00000000, 0xC20002AB, 0xC0000390, 0xC23822F6, 0x00006000, 0x020003A8, 0x008CA362,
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
