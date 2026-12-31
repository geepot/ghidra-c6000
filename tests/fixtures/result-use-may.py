#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Callers that seem to read a callee's A5 after the call on a may-read walk, but on no path the hardware runs.
Usage: IMAGE [be].

Each k (k1..k5) leaves a table address in A5 and returns a byte in A4. A callee's result is 8 bytes (A5:A4) only
where some caller reads A5 after the call before writing it (C6000 Prototypes). k1..k4 and k7 must not get an
8-byte result; k5 and k10 must return A5:A4, and k6 A4.

  u1  SPLOOP || MVK 0,A5 || MVK 0,A4, then the body stores A5:A4: instructions in parallel with SPLOOP run once,
      before the body (SPRUFE8B 7.11.2), so the body stores the zeros, not k1's A5
  u2  SPMASK || MV A3,A5 in the body's first packet runs once (7.11.2); the body and the code after the loop read
      that A5, not k2's
  u3  [!A0] B u3t, then [!A0] B k3 two cycles later: both are taken together; the jump's target sets B3
      (ADDKPC u3r) before k3 starts, so k3 returns to u3r, which does not read A5. The fall-through after k3's
      branch, which stores A5, runs only where neither branch is taken (no call)
  u4  B u4lab with LDW ..,B0 in its delay slots: the load lands as u4lab starts (four delay slots, SPRUFE8B 4.2),
      so [B0] B u4out and [!B0] LDW ..,A5 there see one value of B0: where the branch is not taken, A5 is loaded
      before the store reads it
  u5  the SPLOOP body stores A5:A4 before any write: k5's A5:A4 is read
  u6  CALLP h6 sets B3 to u6r; there MV A4,A0, then [A0] B k6 with nothing setting B3 in its window: k6
      returns to u6r, whose MV reads its A4 (a loop calling k6 until it returns 0), so k6 returns A4
  u7  [A0] B u7x (A0 = k7's A4), then where A0 is 0 LDW ..,A0 and [!A0] MVK 0,A5 in its first delay slot: A0 is
      still 0 there (the load lands four delay slots on), so the MVK surely runs and the STW after it stores 0,
      not k7's A5
  u10 [!A0] BNOP u10x,1: four of its delay slots are the rows after it, which run where it is taken; there
      [!A0] STW A5 stores k10's A5, so k10 returns A5:A4

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes.
C6000ResultUseTest.java "prepare" declares the seventeen functions (k1..k5 at 0x1000 + 0x40 i, u1 0x1140, u2 0x1180,
u3 0x11c0, u4 0x1240, u5 0x1280, h6 0x12c0, k6 0x1300, u6 0x1340,
k7 0x1380, u7 0x13c0, k10 0x1400, u10 0x1440).

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either byte
order. Source:

                .global k1, k2, k3, k4, k5, u1, u2, u3, u4, u5, h6, k6, u6, k7, u7, k10, u10
                .sect ".text"
                .nocmp
    k1:         MVK     .S1     0x400,A5
                LDBU    .D1T1   *A5,A4
                B       .S2     B3
                NOP             5
                .align  64
    k2:         MVK     .S1     0x400,A5
                LDBU    .D1T1   *A5,A4
                B       .S2     B3
                NOP             5
                .align  64
    k3:         MVK     .S1     0x400,A5
                LDBU    .D1T1   *A5,A4
                B       .S2     B3
                NOP             5
                .align  64
    k4:         MVK     .S1     0x400,A5
                LDBU    .D1T1   *A5,A4
                B       .S2     B3
                NOP             5
                .align  64
    k5:         MVK     .S1     0x400,A5
                LDBU    .D1T1   *A5,A4
                B       .S2     B3
                NOP             5
                .align  64
    u1:         STW     .D2T2   B3,*B15--[2]
                CALLP   .S2     k1,B3
                MVK     .S1     0x400,A3
                MVK     .S2     3,B4
                MVC     .S2     B4,ILC
                NOP             3
                SPLOOP  1
    ||          MVK     .S1     0,A5
    ||          MVK     .L1     0,A4
                STDW    .D1T1   A5:A4,*A3++[1]
                SPKERNEL 0,0
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  64
    u2:         STW     .D2T2   B3,*B15--[2]
                CALLP   .S2     k2,B3
                MVK     .S1     0x400,A3
                MVK     .S2     3,B4
                MVC     .S2     B4,ILC
                NOP             3
                SPLOOP  2
                SPMASK  L1
    ||          MV      .L1     A3,A5
                STW     .D1T1   A5,*A3
                SPKERNEL 0,0
                STW     .D2T1   A5,*B14[0]
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  64
    u3:         STW     .D2T2   B3,*B15--[2]
                MV      .L1     A4,A0
         [!A0]  B       .S1     u3t
                NOP             1
         [!A0]  B       .S1     k3
                NOP             5
                STW     .D2T1   A5,*B14[0]
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
    u3t:        MVK     .S1     7,A6
                ADDKPC  .S2     u3r,B3,0
    u3r:        LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  64
    u4:         STW     .D2T2   B3,*B15--[2]
                CALLP   .S2     k4,B3
                MVK     .S1     0x400,A3
                B       .S1     u4lab
                LDW     .D1T2   *A3,B0
                NOP             4
    u4lab: [B0]  B       .S1     u4out
    ||   [!B0]  LDW     .D1T1   *+A3[1],A5
                NOP             5
                STW     .D2T1   A5,*B14[0]
    u4out:      LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  64
    u5:         STW     .D2T2   B3,*B15--[2]
                CALLP   .S2     k5,B3
                MVK     .S1     0x400,A3
                MVK     .S2     3,B4
                MVC     .S2     B4,ILC
                NOP             3
                SPLOOP  1
                STDW    .D1T1   A5:A4,*A3++[1]
                SPKERNEL 0,0
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  64
    h6:         MVK     .S1     1,A4
                B       .S2     B3
                NOP             5
                .align  64
    k6:         MVK     .S1     0x400,A5
                LDBU    .D1T1   *A5,A4
                B       .S2     B3
                NOP             5
                .align  64
    u6:         STW     .D2T2   B3,*B15--[2]
                CALLP   .S2     h6,B3
    u6r:        MV      .L1     A4,A0
                NOP             1
          [A0]  B       .S1     k6
                NOP             5
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  64
    k7:         MVK     .S1     0x400,A5
                LDBU    .D1T1   *A5,A4
                B       .S2     B3
                NOP             5
                .align  64
    u7:         STW     .D2T2   B3,*B15--[2]
                CALLP   .S2     k7,B3
                MV      .L1     A4,A0
          [A0]  B       .S1     u7x
                NOP             5
                LDW     .D2T1   *B15[1],A0
         [!A0]  MVK     .S1     0,A5
                STW     .D2T1   A5,*B14[0]
    u7x:        LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  64
    k10:        MVK     .S1     0x400,A5
                LDBU    .D1T1   *A5,A4
                B       .S2     B3
                NOP             5
                .align  64
    u10:        STW     .D2T2   B3,*B15--[2]
                CALLP   .S2     k10,B3
                MV      .L1     A4,A0
         [!A0]  BNOP    .S1     u10x,1
         [!A0]  STW     .D2T1   A5,*B14[0]
                NOP             3
    u10x:       LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x02820028, 0x02140214, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x02140214, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x02140214, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x02140214, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x02140214, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFD812, 0x01820028, 0x020001AA, 0x069003A2, 0x00004000, 0x00038001, 0x02800029,
    0x0200A358, 0x020C3744, 0x00034000, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000,
    0x01BC54F6, 0x1FFFD812, 0x01820028, 0x020001AA, 0x069003A2, 0x00004000, 0x00838000, 0x00070001,
    0x028C0FD8, 0x028C0274, 0x00034000, 0x02B802F4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000,
    0x01BC54F6, 0x00100FD8, 0xD0000590, 0x00000000, 0xDFFFD810, 0x00008000, 0x02B802F4, 0x01BC52E6,
    0x00006000, 0x000C0362, 0x00008000, 0x030003A8, 0x01850162, 0x01BC52E6, 0x00006000, 0x000C0362,
    0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFD012, 0x01820028, 0x00000310, 0x000C0266, 0x00006000, 0x20000511, 0x328C2264,
    0x00008000, 0x02B802F4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFD012, 0x01820028, 0x020001AA, 0x069003A2, 0x00004000, 0x00038000, 0x020C3744,
    0x00034000, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
    0x020000A8, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x02140214, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFF012, 0x00100FD8, 0x00000000, 0xCFFFF810, 0x00008000, 0x01BC52E6, 0x00006000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x02140214, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFF812, 0x00100FD8, 0xC0000410, 0x00008000, 0x003C22E4, 0xD2800028, 0x02B802F4,
    0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x02140214, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFF812, 0x00100FD8, 0xD0062120, 0xD2B802F4, 0x00004000, 0x01BC52E6, 0x00006000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
