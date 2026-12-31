#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The path walk follows a software-pipelined loop instead of giving up. Usage: IMAGE [be].

f loads A0, sets B4 = 5 where A0 is nonzero (0x100c), calls g with A4 = 7, then copies three words in a SPLOOPW
loop (SPRUFE8B Example 7-7 shape) and returns. g uses only A4. Where A0 is zero the old B4 goes to g, through the
loop, which does not read it, and to f's return, which does not either: C6000 Predicate Drops must drop the
predicate of [A0] MVK 5,B4 (c_drop at 0x100c). The walk gave up at any SP instruction ("a loop buffer replays"),
so the drop was refused. f2 is f with a loop that stores B4 (STW B4): its [A0] MVK 5,B4 (0x108c) keeps its
predicate.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked as predicate-drop-late.py), no
firmware bytes. C6000PredicateDropTest.java "prepare-sploop" declares f and f2; "sploop" checks.

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Source:

                .global f, f2, g
                .sect ".text"
                .nocmp
    f:          STW     .D2T2   B3,*B15--[2]
                LDW     .D1T1   *A4,A0
                NOP             4
          [A0]  MVK     .S2     5,B4
                MVK     .S1     7,A4
                CALLP   .S2     g,B3
                MV      .L1     A4,A1
                ADD     .L2X    A4,8,B0
                MVK     .S1     3,A0
          [A0]  SPLOOPW 1
                LDW     .D1T1   *A1++,A2
                SUB     .S1     A0,1,A0
                NOP     3
                MV      .L2X    A2,B2
                SPKERNEL 0,0
    ||          STW     .D2T2   B2,*B0++
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  64
    f2:         STW     .D2T2   B3,*B15--[2]
                LDW     .D1T1   *A4,A0
                NOP             4
          [A0]  MVK     .S2     5,B4
                MVK     .S1     7,A4
                CALLP   .S2     g,B3
                MV      .L1     A4,A1
                ADD     .L2X    A4,8,B0
                MVK     .S1     3,A0
          [A0]  SPLOOPW 1
                LDW     .D1T1   *A1++,A2
                SUB     .S1     A0,1,A0
                NOP     3
                MV      .L2X    A2,B2
                SPKERNEL 0,0
    ||          STW     .D2T2   B4,*B0++
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  64
    g:          B       .S2     B3
                ADD     .L1     1,A4,A4
                NOP             4"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00100264, 0x00006000, 0xC20002AA, 0x020003A8, 0x10002012, 0x00900FD8, 0x0011105A,
    0x000001A8, 0xC003E000, 0x01043664, 0x0003E1A0, 0x00004000, 0x01081FDA, 0x00034001, 0x010036F6,
    0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00100264, 0x00006000, 0xC20002AA, 0x020003A8, 0x10001012, 0x00900FD8, 0x0011105A,
    0x000001A8, 0xC003E000, 0x01043664, 0x0003E1A0, 0x00004000, 0x01081FDA, 0x00034001, 0x020036F6,
    0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x02102058, 0x00006000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
