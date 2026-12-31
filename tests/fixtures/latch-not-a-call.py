#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Nested branches that the listing takes for calls (the test sets it) and that are none. Usage: IMAGE [be].

  x (1000)   1018 returns through B3; the ADDKPC behind it writes the link of [A0] B h1, which does not go together with it.
  y (1040)   1050 goes to y's own tail 106c, declared as a function: it takes its link from B13 before it returns, so it
             goes back to y's caller.
  z (1080)   control: the tail 10ac returns through the B3 it is entered with: nothing shows that it does not come back, so
             the warning stays.

C6000LatchNotACallTest.java prepare declares the functions and sets the calls.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global x, y, yt, z, zt, h1
            .sect ".text"
    x:      STW     .D2T1   A11,*B15--[2]
            MV      .L1X    B3,A11
            CMPEQ   .L1     0,A4,A0
      [!A0] B       .S1     xe
    ||[!A0] MV      .L2X    A11,B3
      [A0]  B       .S1     h1
      [!A0] BNOP    .S2     B3,3
    ||[!A0] LDW     .D2T1   *++B15[2],A11
            ADDKPC  .S2     xr,B3,0
    xr:     MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP     4
            BNOP    .S2     B3,5
    xe:     NOP     2
            .align  32
    TAIL    .macro  a, e, t
            STW     .D2T2   B13,*B15--[2]
            MV      .L2     B3,B13
            CMPEQ   .L1     0,A4,A0
      [A0]  B       .S1     a
      [!A0] BNOP    .S1     t,3
            NOP
            STW     .D2T1   A4,*B14[1]
    a:      MVK     .S1     1,A4
            STW     .D2T1   A4,*B14[2]
            CALLP   .S2     h1,B3
            STW     .D2T1   A4,*B14[3]
            .endm
    y:      TAIL    ya, ye, yt
    yt:     MV      .L2     B13,B3
            LDW     .D2T2   *++B15[2],B13
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    z:      TAIL    za, ze, zt
    zt:     LDW     .D2T2   *++B15[2],B13
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    h1:     STW     .D2T1   A4,*B14[4]
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x05BC54F4, 0x058C1FD8, 0x00100A58, 0xD0000691, 0xD1AC1FDA, 0xC0001810, 0xD08C6363, 0xD5BC52E4,
    0x01810162, 0x01AC1FDA, 0x05BC52E4, 0x00006000, 0x008CA362, 0x00002000, 0x00000000, 0x00000000,
    0x06BC54F6, 0x068C0FDA, 0x00100A58, 0xC0000390, 0xD00B6120, 0x00000000, 0x023822F4, 0x020000A8,
    0x023842F4, 0x10000C12, 0x023862F4, 0x01B40FDA, 0x06BC52E6, 0x00006000, 0x008CA362, 0x00000000,
    0x06BC54F6, 0x068C0FDA, 0x00100A58, 0xC0000390, 0xD00B6120, 0x00000000, 0x023822F4, 0x020000A8,
    0x023842F4, 0x10000412, 0x023862F4, 0x06BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000,
    0x023882F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
