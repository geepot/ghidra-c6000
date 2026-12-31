#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A predicated call by branch, nested with two jumps, whose callee saves B3 with a 16-bit push. Usage: IMAGE [be].

f: [!A0] B fz, [A0] B s in its window, and [A0] BNOP fz,1 in both windows, on an A0 that MVK has cleared where s
was called; ADDKPC sets B3 = fr (1024). Where A4 is 1, s runs and returns to fr, whose STW stores its result
(SPRUFE8B 3.6, 4.2.6; SPRAB89B 3.1). Nothing else names s (10c0), so whether f's branch is a call is decided from
the code of s: it stores B3 on the stack, calls h, and takes B3 back before it branches through it. The store
and the load are the 16-bit STW .D2 B3,*B15--[2] and LDW .D2 *++B15[2],B3 (Dpp, SPRUFE8B Figure C-21). Taken for
a jump, the branch ends f there: 1024 is in no function, and the C drops the store.

g is f again, with t (1080), whose push and pop are 32-bit: a control.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, compressed, linked at 0x1000; checked with TI dis6x), no
firmware bytes. The shape is one a compiled firmware image has.

WORDS are the linked image's 32-bit words from 0x1000. A word that holds two 16-bit slots runs the one in its low
half first in either byte order (SPRUFE8B 3.10.2.3).
Source:

                .global f, g, h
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
    g:          STW     .D2T2   B3,*B15--[2]
                CMPEQ   .L1     1,A4,A0
                MV      .L1     A0,A1
         [!A0]  B       .S2     gz
         [A0]   B       .S2     t
                NOP             1
         [A1]   MVK     .L1     0,A0
         [A0]   BNOP    .S1     gz,1
                ADDKPC  .S2     gr,B3,0
    gr:         STW     .D2T1   A4,*B14[1]
                NOP             1
    gz:         LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  32
    t:          STW     .D2T2   B3,*B15--[10]
                CALLP   .S2     h,B3
                LDW     .D2T2   *++B15[10],B3
                NOP             5
                B       .S2     B3
                NOP             5
                .align  32
    h:          MVK     .S1     7,A4
                B       .S2     B3
                NOP             5
                .align  32
    s:          STW     .D2T2   B3,*B15--[2]
                STW     .D2T1   A10,*B15--[2]
                MV      .L1     A4,A10
                MV      .S1     A4,A5
                MV      .L1     A5,A6
                CALLP   .S2     h,B3
                MV      .L1     A10,A5
                MV      .S1     A10,A6
                LDW     .D2T1   *++B15[2],A10
                LDW     .D2T2   *++B15[2],B3
                NOP             5
                BNOP    .S2     B3,5
                MV      .L1     A5,A6
                MV      .L1     A5,A6
                MV      .L1     A5,A6
                MV      .L1     A5,A6
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x222631F7, 0x00800FD8, 0xD0000592, 0xC0001812, 0x00000000, 0x8000A358, 0xC0162120, 0xE0200000,
    0x01810162, 0x023802F4, 0x00000000, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000,
    0x222631F7, 0x00800FD8, 0xD0000592, 0xC0000812, 0x00000000, 0x8000A358, 0xC0162120, 0xE0200000,
    0x01810162, 0x023822F4, 0x00000000, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000,
    0x01BD54F6, 0x10000412, 0x01BD52E6, 0x01EF8C6E, 0x00008000, 0x00000000, 0x00000000, 0xE1000000,
    0x01EFE212, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0200000,
    0x257731F7, 0xA24E4646, 0xFE1BC2C6, 0xC50EA506, 0x71F76577, 0xA1EF8C6E, 0xC2C6C2C6, 0xEFE08000,
    0x03140FD8, 0x03140FD8, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
