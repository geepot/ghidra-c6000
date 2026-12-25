#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A nest of branches whose first label is reached by jumps only, or with a branch in flight. Usage: IMAGE [be].

  r (1000)   the loop goes back to 1020 with [!A1] B h1 in the jump's delay slots, so its link 1028 is written at the jump's
             target. 1030 is jumped to from 100c as well, which sets A1: h1 is not called on that way.
  q (10c0)   the listing has a return point at 10dc, behind the call issued at 10d0 (the test sets it). That call comes back
             behind the nest, at 10e4: 10dc is no way into it.
  k (1060)   control: r without the write of A1: h1 may be entered with another link, so the warning stays.

C6000LatchRealWaysTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global r, q, k, h1, h2
            .sect ".text"
    r:      STW     .D2T2   B3,*B15--[2]
            MV      .L1     A6,A2
            CMPEQ   .L1     0,A8,A1
      [A2]  B       .S1     rb
            MVK     .S1     1,A1
            NOP     4
            B       .S1     h1
            NOP     3
    rt:     MVK     .S1     7,A5
            ADDKPC  .S2     re,B3,0
    re:     MV      .L1     A4,A1
      [!A1] BNOP    .S1     rt,1             ; the loop goes back
    rb:
      [!A1] B       .S1     h1              ; lands behind t's ADDKPC
            NOP     5
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    k:      STW     .D2T2   B3,*B15--[2]
            MV      .L1     A6,A2
            CMPEQ   .L1     0,A8,A1
      [A2]  B       .S1     kb
            NOP
            NOP     4
            B       .S1     h1
            NOP     3
    kt:     MVK     .S1     7,A5
            ADDKPC  .S2     ke,B3,0
    ke:     MV      .L1     A4,A1
      [!A1] BNOP    .S1     kt,1             ; the loop goes back
    kb:
      [!A1] B       .S1     h1              ; lands behind t's ADDKPC
            NOP     5
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    q:      STW     .D2T2   B3,*B15--[2]
            CMPEQ   .L2X    0,A4,B0
            MV      .L2     B0,B1
      [!B0] B       .S1     qx
      [B0]  B       .S1     h1
    ||[!B0] CMPEQ   .L2X    1,A6,B0
      [B1]  MVK     .L2     1,B0
      [!B0] BNOP    .S1     qe,2
            ADDKPC  .S2     qr,B3,0
    qr:     STW     .D2T1   A4,*B14[1]
            MVK     .L2     1,B0
    qx:
      [!B0] LDW     .D2T2   *++B15[2],B3
            STW     .D2T1   A4,*B14[2]
            ADD     .L1     A4,2,A4         ; lands here for qe
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    qe:     STW     .D2T1   A4,*B14[3]
            NOP
            BNOP    .S2     B3,5
            .align  32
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
    0x01BC54F6, 0x01180FD8, 0x00A00A58, 0xA0000610, 0x008000A8, 0x00006000, 0x00002410, 0x00004000,
    0x028003A8, 0x01820162, 0x00900FD8, 0x90002120, 0x90002010, 0x00008000, 0x01BC52E6, 0x00006000,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x01180FD8, 0x00A00A58, 0xA0000610, 0x00000000, 0x00006000, 0x00001810, 0x00004000,
    0x028003A8, 0x01820162, 0x00900FD8, 0x90002120, 0x90001410, 0x00008000, 0x01BC52E6, 0x00006000,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00101A5A, 0x00800FDA, 0x30000590, 0x20000C11, 0x30183A5A, 0x4004A35A, 0x30114120,
    0x01810162, 0x023822F4, 0x0004A35A, 0x31BC52E6, 0x023842F4, 0x02104058, 0x01BC52E6, 0x00006000,
    0x008CA362, 0x023862F4, 0x00000000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x023882F4, 0x008CA362, 0x0238A2F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
