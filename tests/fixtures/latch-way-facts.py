#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""What is known on the way into a nest of branches. Usage: IMAGE [be].

  p (1000)   the call at 1004 has come back before the nest, so what the code behind it writes is known: [!A0] B h1 at 1030
             does not go with 1014's jump in flight.
  v (1060)   [!B0] B at 1070 did not go where control reaches 1078, so [!B0] LDW does not run and A0 stays: one of 107c and
             1084 goes.
  w (10c0)   control: the load tests B1, of which nothing is known: h1 may be called where no link is written for it, so the
             warning stays.

C6000LatchWayFactsTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global p, v, w, h1, h2
            .sect ".text"
    p:      STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     h1,B3
            CMPEQ   .L2X    0,A4,B0
      [B0]  B       .S1     px
      [!B0] B       .S1     h2
      [B0]  B       .S1     pz
            MVK     .S1     1,A0
            NOP     2
            ADDKPC  .S2     pr,B3,0
    pr:     LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    px:
      [!A0] B       .S1     h1              ; pz's branch is still in flight
            ADD     .L1     A4,1,A4
    pz:     STW     .D2T1   A4,*B14[1]
            NOP     5
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    SAME    .macro  f, a, r, q
            STW     .D2T2   B3,*B15--[2]
            CMPEQ   .L1     0,A4,A0
            CMPEQ   .L2X    0,A8,B0
            CMPEQ   .L2X    0,A6,B1
      [!B0] B       .S1     q
            NOP     4
      [!f]  LDW     .D2T1   *B14[1],A0
      [A0]  B       .S1     a
            NOP     3
      [!A0] B       .S1     h1
            NOP     4
            ADDKPC  .S2     r,B3,0
    r:      STW     .D2T1   A4,*B14[2]
    q:      LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    a:      MVK     .S1     3,A5
            STW     .D2T1   A5,*B14[3]
            NOP     4
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
            .endm
    v:      SAME    B0, va, vr, vq
    w:      SAME    B1, wa, wr, wq
    h1:     STW     .D2T1   A4,*B14[4]
            BNOP    .S2     B3,5
    h2:     STW     .D2T1   A4,*B14[5]
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x10002412, 0x00101A5A, 0x20000610, 0x30002510, 0x20000710, 0x000000A8, 0x00002000,
    0x01810162, 0x01BC52E6, 0x00006000, 0x008CA362, 0xD0002010, 0x02102058, 0x023822F4, 0x00008000,
    0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00100A58, 0x00201A5A, 0x00981A5A, 0x30000690, 0x00006000, 0x303822E4, 0xC0000810,
    0x00004000, 0xD0001410, 0x00006000, 0x01840162, 0x023842F4, 0x01BC52E6, 0x00006000, 0x008CA362,
    0x028001A8, 0x02B862F4, 0x00006000, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00100A58, 0x00201A5A, 0x00981A5A, 0x30000690, 0x00006000, 0x503822E4, 0xC0000810,
    0x00004000, 0xD0000810, 0x00006000, 0x01840162, 0x023842F4, 0x01BC52E6, 0x00006000, 0x008CA362,
    0x028001A8, 0x02B862F4, 0x00006000, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000,
    0x023882F4, 0x008CA362, 0x0238A2F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
