#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""call-return-relift with a landing that two branches share. Usage: IMAGE [be].

f and s are those of call-return-relift, but where the first branch goes (fz), the third one, [A0] BNOP fx,1, may go
too and is still in flight (SPRUFE8B 3.6, 4.2.6): it lands behind the fourth row there, NOP 1 at 103a. That row is also
the last delay slot of [!B0] BNOP fx,0, so the first lifting latches that branch as well and the row carries two
landings, one of them another branch's. The second lifting, with f's branch to s (1080) as a call, replaces its own
landing there and keeps the other; counted as a third, it was refused and f ended at the call.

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
         [!A0]  CMPEQ   .L1     2,A6,A0
         [A1]   MVK     .L1     0,A0
         [A0]   BNOP    .S1     fx,1
                ADDKPC  .S2     fr,B3,0
    fr:         STW     .D2T1   A4,*B14[0]
                LDW     .D2T2   *B14[1],B0
                NOP             4
         [!B0]  BNOP    .S1     fx,0
                NOP             1
    fz:         MVK     .S1     1,A5
                MVK     .S1     2,A6
                MVK     .S1     3,A7
                NOP             1
                STW     .D2T1   A5,*B14[2]
    fx:         LDW     .D2T2   *++B15[2],B3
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
    0x222631F7, 0x00800FD8, 0xD0000692, 0xC0001012, 0xD0184A58, 0x8000A358, 0xC0222120, 0xE0200000,
    0x01810162, 0x023802F4, 0x003822E6, 0x30120120, 0x00000000, 0x43122292, 0x0C6E6392, 0xEC100000,
    0x02B842F4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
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
