#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Functions that return through a copy of B3 in a register a call may change. Usage: IMAGE [be].

A compiler may keep a value in a caller-save register across a call to a callee known not to modify it (SPRAB89B 3.7):

  f (1000)  copies B3 to A2, calls d through a far-call trampoline (td: MVK/MVKH B31 ; B B31, 5.3.2) and ends in B A2
  g (1020)  copies B3 to B9 in the delay slots of its first branch, which run whatever it does (SPRUFE8B 4.2.6), calls
            d and ends in BNOP B9,5

d (10c0) issues branches in each other's windows, as hand-written division helpers do. The order it runs in need not be
known: nothing in it writes A2 or B9. So 100c and 1038 are returns. Controls, which stay jumps through a register:

  h (1040)  its callee w writes A2 on one path
  k (1060)  its callee tm goes where a word in memory says, so what runs there is not known

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes. The shapes are
ones a compiled firmware image has. C6000LinkCopyReturnTest.java "prepare" declares f, g, h and k.

Source:

                .global f, g, h, k
                .sect ".text"
                .nocmp
    f:          MV      .L1X    B3,A2
                CALLP   .S2     td,B3
                STW     .D2T1   A4,*+B14[1]
                B       .S2X    A2
                NOP             5
                .align  32
    g:          CMPGT   .L1     0,A4,A0
         [A0]   B       .S1     gx
                MV      .L2     B3,B9
                NOP             4
                CALLP   .S2     d,B3
    gx:         STW     .D2T1   A4,*+B14[2]
                BNOP    .S2     B9,5
                .align  32
    h:          MV      .L1X    B3,A2
                CALLP   .S2     w,B3
                STW     .D2T1   A4,*+B14[3]
                B       .S2X    A2
                NOP             5
                .align  32
    k:          MV      .L1X    B3,A2
                CALLP   .S2     tm,B3
                STW     .D2T1   A4,*+B14[4]
                B       .S2X    A2
                NOP             5
                .align  32
    td:         MVKL    .S2     d,B31
                MVKH    .S2     d,B31
                B       .S2     B31
                NOP             5
                .align  32
    tm:         LDW     .D2T2   *+B14[5],B31
                NOP             4
                B       .S2     B31
                NOP             5
                .align  32
    d:          CMPGTU  .L2X    B4,A4,B1
                CMPEQ   .L2     0,B4,B0
         [B1]   B       .S2     dx
         [B0]   B       .S2     dx
                SHL     .S1     A4,1,A4
                SUB     .L1     A4,1,A5
                NOP             3
                MV      .L1     A5,A4
    dx:         B       .S2     B3
                NOP             5
                .align  32
    w:          CMPEQ   .L1     0,A4,A0
         [A0]   MVK     .S1     1,A2
                B       .S2     B3
         [A0]   STW     .D2T1   A2,*+B14[6]
                NOP             4
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x010C1FD8, 0x10001012, 0x023822F4, 0x00081362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
    0x001008D8, 0xC0000290, 0x048C0FDA, 0x00006000, 0x10001412, 0x023842F4, 0x00A4A362, 0x00000000,
    0x010C1FD8, 0x10001812, 0x023862F4, 0x00081362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
    0x010C1FD8, 0x10000812, 0x023882F4, 0x00081362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
    0x0F88602A, 0x0F80006A, 0x007C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0FB8A2E6, 0x00006000, 0x007C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x009099FA, 0x00100A5A, 0x40000412, 0x20000412, 0x02102CA0, 0x0293E058, 0x00004000, 0x02140FD8,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00100A58, 0xC10000A8, 0x000C0362, 0xC138C2F4, 0x00006000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
