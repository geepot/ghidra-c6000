#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A branch that lands later on the way a jump takes than in address order. Usage: IMAGE [be].

[!B0] B issues in the delay slots of a jump and lands where that went, behind an instruction past the one it would land
behind if the code ran straight on.

  late (1000)   a jump to k or l always goes, so nothing runs straight on: [!B0] B lands behind 1038 only.
  fall (1060)   control: the jump to k is on A1, so the code may also run straight on, and it lands at 108c there.

C6000LatchLateLandingTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global late, fall
            .sect ".text"
    LATE    .macro  p, k, l, e
            CMPEQ   .L1     0,A8,A1
            CMPEQ   .L1     0,A4,A0
      [p]   BNOP    .S1     k,2
      [!A0] BNOP    .S1     l,2
            MV      .L1     A6,A7
            CMPEQ   .L2X    0,A6,B0
      [!B0] B       .S1     e               ; in flight where the jump to l lands
    k:      ADD     .L1     A7,1,A7
            ADD     .L1     A7,2,A7
            ADD     .L1     A7,3,A7
    l:      ADD     .L1     A7,4,A7
            ADD     .L1     A7,5,A7         ; the sixth cycle in address order
            ADD     .L1     A7,6,A7
            ADD     .L1     A7,7,A7
            ADD     .L1     A7,8,A7         ; the sixth cycle on the way to l
            ADD     .L1     A7,9,A7
    e:      MV      .L1     A7,A4
            BNOP    .S2     B3,5
            .align  32
            .endm
    late:   LATE    A0, lk, ll, le
    fall:   LATE    A1, fk, fl, fe
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00A00A58, 0x00100A58, 0xC0074120, 0xD00A4120, 0x03980FD8, 0x00181A5A, 0x30000810, 0x039C2058,
    0x039C4058, 0x039C6058, 0x039C8058, 0x039CA058, 0x039CC058, 0x039CE058, 0x039D0058, 0x039D2058,
    0x021C0FD8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00A00A58, 0x00100A58, 0x80074120, 0xD00A4120, 0x03980FD8, 0x00181A5A, 0x30000810, 0x039C2058,
    0x039C4058, 0x039C6058, 0x039C8058, 0x039CA058, 0x039CC058, 0x039CE058, 0x039D0058, 0x039D2058,
    0x021C0FD8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
