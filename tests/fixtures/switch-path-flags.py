#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Switches over a table whose index or guard flag is also written by instructions that do not run where the dispatch
does. Usage: IMAGE [be].

A condition register is tested at the beginning of E1 (SPRUFE8B 3.6), and a branch that lands before the dispatch issues
was not taken where the dispatch runs (4.2.6), so its flag was zero.

  beside (1000)     [B0] B leave with a copy of B0 to A1 in its own packet: A1 is zero too, and [A1] LDW leaves the index
                    alone. 10 + a for a in 0 to 3, 99 above, 77 for b == 0.
  behind (1040)     the copy A2 one packet after the branch: [A2] CMPEQ does not write the guard's flag. As beside.
  either (1078)     come in at by a jump on A0, which a compare then writes again. [A0] ADD || [!A0] SHL both write the
                    index; [A0] B dflt behind them, not taken, says that SHL ran. 9 + a for a in 1 to 4.

Controls, whose dispatch no table bounds:

  rewritten (10c0)  B0 is written again between the branch and the copy.
  samepkt (1100)    [A1] LDW is in the copy's own packet, so it reads A1 as it was before (3.4).
  apart (1140)      A0 is written again between the two writes of the index and the branch.
  maybe (1194)      the compare runs under [A2], an input: where it does not run, its flag says nothing of the index.

C6000SwitchPathFlagsTest.java prepare declares the seven.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked at 0x1000; checked with TI dis6x), no firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000.
Source:

            .global beside, behind, either, rewritten, samepkt, apart, maybe
            .sect ".text"
            .nocmp
    beside: CMPEQ   .L2     0,B4,B0
    ||      MV      .L1     A4,A3
      [B0]  B       .S1     leave
    ||      MV      .L1X    B0,A1
            CMPLTU  .L1     3,A3,A0
      [A1]  LDW     .D1T1   *+A7[0],A3
      [A0]  B       .S1     dflt
    ||      MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            NOP     3
            SHL     .S1     A3,2,A3
            ADD     .L1X    A3,B5,A3
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    behind: CMPEQ   .L2     0,B4,B0
    ||      MV      .L1     A4,A3
      [B0]  B       .S1     leave
            MV      .L1X    B0,A2
            CMPLTU  .L1     3,A3,A0
      [A2]  CMPEQ   .L1     A6,A3,A0
      [A0]  B       .S1     dflt
    ||      MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            SHL     .S1     A3,2,A3
            ADD     .L1X    A3,B5,A3
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    either: CMPEQ   .L1     0,A6,A0
    ||      MV      .S1     A4,A3
      [!A0] BNOP    .S1     ei2,5
            BNOP    .S2     B3,4
            MVK     .S1     55,A4
    ei2:    SUB     .L1     A3,1,A5
            CMPLTU  .L1     3,A5,A0
      [A0]  ADD     .D1     A3,2,A3
    ||[!A0] SHL     .S1     A3,2,A3
      [A0]  B       .S1     dflt
    ||[!A0] SUB     .D1     A3,4,A3
    ||[!A0] MVKL    .S2     tbl,B5
      [!A0] MVKH    .S2     tbl,B5
            ADD     .L1X    A3,B5,A3
            NOP     3
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    rewritten:
            CMPEQ   .L2     0,B4,B0
    ||      MV      .L1     A4,A3
      [B0]  B       .S1     leave
            CMPEQ   .L2     1,B4,B0
            MV      .L1X    B0,A1
            CMPLTU  .L1     3,A3,A0
      [A1]  LDW     .D1T1   *+A7[0],A3
      [A0]  B       .S1     dflt
    ||      MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            NOP     3
            SHL     .S1     A3,2,A3
            ADD     .L1X    A3,B5,A3
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    samepkt:
            CMPEQ   .L2     0,B4,B0
    ||      MV      .L1     A4,A3
            CMPLTU  .L1     3,A3,A0
      [B0]  B       .S1     leave
    ||      MV      .L1X    B0,A1
    ||[A1]  LDW     .D1T1   *+A7[0],A3
      [A0]  B       .S1     dflt
    ||      MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            NOP     3
            SHL     .S1     A3,2,A3
            ADD     .L1X    A3,B5,A3
            NOP     2
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    apart:  CMPEQ   .L1     0,A6,A0
    ||      MV      .S1     A4,A3
      [!A0] BNOP    .S1     ap2,5
            BNOP    .S2     B3,4
            MVK     .S1     55,A4
    ap2:    SUB     .L1     A3,1,A5
            CMPLTU  .L1     3,A5,A1
            CMPEQ   .L1     0,A8,A0
      [A0]  ADD     .D1     A3,2,A3
    ||[!A0] SHL     .S1     A3,2,A3
            CMPEQ   .L1     0,A9,A0
      [A0]  B       .S1     leave
      [A1]  B       .S1     dflt
    ||[!A0] SUB     .D1     A3,4,A3
    ||[!A0] MVKL    .S2     tbl,B5
      [!A0] MVKH    .S2     tbl,B5
            ADD     .L1X    A3,B5,A3
            NOP     3
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    maybe:  MV      .L1     A4,A3
    ||      MV      .S1     A6,A2
    ||      ZERO    .D1     A0
      [A2]  CMPLTU  .L1     3,A3,A0
      [A0]  B       .S1     dflt
    ||      MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            SHL     .S1     A3,2,A3
            ADD     .L1X    A3,B5,A3
            NOP     2
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    k0:     BNOP    .S2     B3,4
            MVK     .S1     10,A4
    k1:     BNOP    .S2     B3,4
            MVK     .S1     11,A4
    k2:     BNOP    .S2     B3,4
            MVK     .S1     12,A4
    k3:     BNOP    .S2     B3,4
            MVK     .S1     13,A4
    dflt:   BNOP    .S2     B3,4
            MVK     .S1     99,A4
    leave:  BNOP    .S2     B3,4
            MVK     .S1     77,A4
            .align  32
    tbl:    .word   k0, k1, k2, k3
            .word   leave, leave, leave
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00100A5B, 0x01900FD9, 0x00000000, 0x20003E11, 0x00801FD8, 0x000C6BD8, 0x819C0264, 0xC0003D11,
    0x0289002A, 0x0280006A, 0x00004000, 0x018C4CA0, 0x01947078, 0x018C0264, 0x00006000, 0x008CB362,
    0x00100A5B, 0x01900FD8, 0x20003610, 0x01001FD8, 0x000C6BD8, 0xA00CCA78, 0xC0003511, 0x0289002A,
    0x0280006A, 0x018C4CA0, 0x01947078, 0x018C0264, 0x00006000, 0x008CB362, 0x00180A59, 0x019006A0,
    0xD003A120, 0x008C8362, 0x02001BA8, 0x028FE058, 0x00146BD8, 0xC18C4941, 0xD18C4CA0, 0xC0002D11,
    0xD18C89C1, 0xD289002A, 0xD280006A, 0x01947078, 0x00004000, 0x018C0264, 0x00006000, 0x008CB362,
    0x00100A5B, 0x01900FD8, 0x20002610, 0x00102A5A, 0x00801FD8, 0x000C6BD8, 0x819C0264, 0xC0002511,
    0x0289002A, 0x0280006A, 0x00004000, 0x018C4CA0, 0x01947078, 0x018C0264, 0x00006000, 0x008CB362,
    0x00100A5B, 0x01900FD8, 0x000C6BD8, 0x20001E11, 0x00801FD9, 0x819C0264, 0xC0001D11, 0x0289002A,
    0x0280006A, 0x00004000, 0x018C4CA0, 0x01947078, 0x00002000, 0x018C0264, 0x00006000, 0x008CB362,
    0x00180A59, 0x019006A0, 0xD005A120, 0x008C8362, 0x02001BA8, 0x028FE058, 0x00946BD8, 0x00200A58,
    0xC18C4941, 0xD18C4CA0, 0x00240A58, 0xC0001210, 0x80001111, 0xD18C89C1, 0xD289002A, 0xD280006A,
    0x01947078, 0x00004000, 0x018C0264, 0x00006000, 0x008CB362, 0x01900FD9, 0x011806A1, 0x00000040,
    0xA00C6BD8, 0xC0000911, 0x0289002A, 0x0280006A, 0x018C4CA0, 0x01947078, 0x00002000, 0x018C0264,
    0x00006000, 0x008CB362, 0x008C8362, 0x02000528, 0x008C8362, 0x020005A8, 0x008C8362, 0x02000628,
    0x008C8362, 0x020006A8, 0x008C8362, 0x020031A8, 0x008C8362, 0x020026A8, 0x00000000, 0x00000000,
    0x000011C8, 0x000011D0, 0x000011D8, 0x000011E0, 0x000011F0, 0x000011F0, 0x000011F0, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
