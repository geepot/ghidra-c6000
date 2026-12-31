#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch whose dispatch is latched, whose flows were set wrong after it was latched. Usage: IMAGE [be].

  s (1000)  a > 2 leaves by B dn; else [!A0] B disp goes to the dispatch (1028) with A3 = tbl[a]. The dispatch lies in the
            window of the B dn2 before it, so it is latched, and lands on its own row (SPRUFE8B 4.2.6).

C6000LatchedSwitchFlowsTest.java gives the latched dispatch flows to addresses outside the program, as Ghidra's switch
analysis did on a firmware image from an intermediate lifting (the index less a constant), and runs C6000 Jump Tables on s
again: it must put the table's in their place, with k0, k1 and k2 in s's body.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked at 0x1000; checked with TI dis6x), no firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000.
Source:

                .global s, k0, k1, k2, tbl
                .sect ".text"
    s:          CMPLTU  .L1     2,A4,A0
                MVKL    .S1     tbl,A3
                MVKH    .S1     tbl,A3
         [!A0]  BNOP    .S1     disp,0
         [!A0]  LDW     .D1T1   *+A3[A4],A3
                NOP             4
                BNOP    .S1     dn,2
                BNOP    .S1     dn2,1
                MVK     .L1     9,A4
    disp:       NOP             2
                BNOP    .S2X    A3,5
    dn:         NOP             3
    dn2:        BNOP    .S2     B3,5
                .align  32
    k0:         MVK     .S1     10,A4
                BNOP    .S2     B3,5
                .align  32
    k1:         MVK     .S1     11,A4
                BNOP    .S2     B3,5
                .align  32
    k2:         MVK     .S1     12,A4
                BNOP    .S2     B3,5
                .align  32
    tbl:        .word   k0, k1, k2
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00104BD8, 0x01885028, 0x01800068, 0xD0090120, 0xD18C8A64, 0x00006000, 0x000B4120, 0x000C2120,
    0x0224A358, 0x00002000, 0x008CB362, 0x00004000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
    0x02000528, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x020005A8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02000628, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00001040, 0x00001060, 0x00001080, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
