#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Jumps that always go and land right before another function. Usage: IMAGE [be].

  u (1000)   the loop goes back from 102c, right behind a CALLP, with the call at its top issued in the delay slots. The
             branch lands behind 1038, and another function starts at 103c: a jump that may not go lets u run on into it.
  p (1060)   the jump of 1088 is under [!A0]; where it does not go, the one at 1084 under [A0] has left before 1094.
  j (10c0)   two jumps land behind 1108: 10fc's, and 10f0's, which is in flight where 10e8 goes to 1104.
  w (1120)   control: the jump of 1134 is under [A0] alone: w may run on into the function at 1140.
  s (1180)   control: the jump of 11ac is under [!B0], and B0 is 1 where A0 is not zero: it may not go. The software loop behind
             11b4 is not decoded when the nest is lifted (the test clears it).
  r (1200)   control: the same with plain code behind 1234.

C6000LatchBeforeEntryTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global u, ut, p, pt, j, jt, w, wt, h1, s, r
            .sect ".text"
    u:      STW     .D2T2   B3,*B15--[2]
            B       .S1     h1
            NOP     3
    ub:     MVK     .S1     3,A5
            ADDKPC  .S2     ur,B3,0
    ur:     CMPEQ   .L1     0,A4,A0
      [!A0] BNOP    .S1     um,5
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    um:     CALLP   .S2     h1,B3
            B       .S1     ub
            MVK     .S1     5,A6
            B       .S1     h1
            NOP     3
    ut:     STW     .D2T2   B13,*B15--[2]
            MVK     .S1     9,A4
            LDW     .D2T2   *++B15[2],B13
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    p:      STW     .D2T2   B3,*B15--[2]
            BNOP    .S1     pi,5
    pa:     LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    pi:     B       .S1     h1
    pb:     MVK     .S1     3,A5
            ADDKPC  .S2     pr,B3,3
    pr:     CMPEQ   .L1     0,A4,A0
      [A0]  B       .S1     pa
      [!A0] BNOP    .S1     pb,2
            MVK     .S1     5,A6
            ADD     .L1     A4,1,A4
            B       .S1     h1
    pt:     STW     .D2T2   B13,*B15--[2]
            MVK     .S1     9,A4
            LDW     .D2T2   *++B15[2],B13
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    j:      STW     .D2T2   B3,*B15--[2]
            B       .S1     h1
    jb:     MVK     .S1     3,A5
            ADDKPC  .S2     jr,B3,3
    jr:     CMPEQ   .L1     1,A4,A1
            CMPEQ   .L1     0,A4,A0
      [!A1] BNOP    .S1     jm,5
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    jm:
      [!A0] B       .S1     jl
            NOP
      [!A0] B       .S1     jb
            NOP     3
            ADD     .L1     A4,1,A4
            B       .S1     jb
            NOP     3
    jl:     STW     .D2T1   A4,*B14[1]
            B       .S1     h1
    jt:     STW     .D2T2   B13,*B15--[2]
            MVK     .S1     9,A4
            LDW     .D2T2   *++B15[2],B13
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    w:      STW     .D2T2   B3,*B15--[2]
            B       .S1     h1
    wb:     MVK     .S1     3,A5
            ADDKPC  .S2     wr,B3,3
    wr:     CMPEQ   .L1     0,A4,A0
      [A0]  B       .S1     wb
            NOP     4
      [A0]  B       .S1     h1
    wt:     STW     .D2T2   B13,*B15--[2]
            MVK     .S1     9,A4
            LDW     .D2T2   *++B15[2],B13
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    h1:     STW     .D2T1   A4,*B14[4]
            BNOP    .S2     B3,5
            .align  32
    s:      STW     .D2T2   B3,*B15--[2]
            MV      .L2X    A4,B7
    sl:     LDW     .D2T1   *B14[6],A0
            MV      .L1X    B7,A5
            NOP     3
      [!A0] B       .S1     sx
      [!A0] MVK     .S2     0,B0
    ||[A0]  CMPLTU  .L2X    B6,A5,B0
      [B0]  B       .S1     sy
    ||[!A0] CMPEQ   .L2     B7,B4,B0
    ||[A0]  MVK     .S2     1,B0
      [!B0] BNOP    .S1     sl,2
            NOP     2
            MVK     .L1     1,A1            ; lands here
            MVK     .S1     4,A3
            MVC     .S2X    A3,ILC
            NOP     3
            SPLOOP  1
            ADD     .L1     A6,1,A6
            SPKERNEL 0,0
            STW     .D2T1   A6,*B14[2]
    sy:     ADD     .L2     B7,1,B7
    sx:     STW     .D2T2   B7,*B14[1]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    r:      STW     .D2T2   B3,*B15--[2]
            MV      .L2X    A4,B7
    rl:     LDW     .D2T1   *B14[6],A0
            MV      .L1X    B7,A5
            NOP     3
      [!A0] B       .S1     rx
      [!A0] MVK     .S2     0,B0
    ||[A0]  CMPLTU  .L2X    B6,A5,B0
      [B0]  B       .S1     ry
    ||[!A0] CMPEQ   .L2     B7,B4,B0
    ||[A0]  MVK     .S2     1,B0
      [!B0] BNOP    .S1     rl,2
            NOP     2
            MVK     .L1     1,A1            ; lands here
            ADD     .L1     A6,1,A6
            STW     .D2T1   A6,*B14[2]
    ry:     ADD     .L2     B7,1,B7
    rx:     STW     .D2T2   B7,*B14[1]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00002C10, 0x00004000, 0x028001A8, 0x01850162, 0x00100A58, 0xD00AA120, 0x01BC52E6,
    0x00006000, 0x008CA362, 0x10002812, 0x0FFFFD90, 0x030002A8, 0x00002810, 0x00004000, 0x06BC54F6,
    0x020004A8, 0x06BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x0005A120, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00002010, 0x028001A8, 0x01886162,
    0x00100A58, 0xCFFFFD10, 0xDFFE4120, 0x030002A8, 0x02102058, 0x00001C10, 0x06BC54F6, 0x020004A8,
    0x06BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00001410, 0x028001A8, 0x01846162, 0x00902A58, 0x00100A58, 0x900AA120, 0x01BC52E6,
    0x00006000, 0x008CA362, 0xD0000490, 0x00000000, 0xDFFFFD10, 0x00004000, 0x02102058, 0x0FFFFD10,
    0x00004000, 0x023822F4, 0x00000C10, 0x06BC54F6, 0x020004A8, 0x06BC52E6, 0x00006000, 0x008CA362,
    0x01BC54F6, 0x00000810, 0x028001A8, 0x01846162, 0x00100A58, 0xC0000110, 0x00006000, 0xC0000810,
    0x06BC54F6, 0x020004A8, 0x06BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
    0x023882F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x03901FDA, 0x0038C2E4, 0x029C1FD8, 0x00004000, 0xD0000B10, 0xD000002B, 0xC014DBFA,
    0x20000691, 0xD010EA7B, 0xC00000AA, 0x3FFA4120, 0x00002000, 0x0084A358, 0x01800228, 0x068C13A2,
    0x00004000, 0x00038000, 0x03182058, 0x00034000, 0x033842F4, 0x039C205A, 0x03B822F6, 0x01BC52E6,
    0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x03901FDA, 0x0038C2E4, 0x029C1FD8, 0x00004000, 0xD0000890, 0xD000002B, 0xC014DBFA,
    0x20000411, 0xD010EA7B, 0xC00000AA, 0x3FFA4120, 0x00002000, 0x0084A358, 0x03182058, 0x033842F4,
    0x039C205A, 0x03B822F6, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
