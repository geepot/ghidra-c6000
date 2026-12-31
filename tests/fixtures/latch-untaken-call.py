#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A call that does not go, on the way to code that reads what was known before it. Usage: IMAGE [be].

  b (1000)   where [B0] B h1 does not go and [!A0] BNOP 1084 does, [!A0] MVK writes B0 at 1040, so [!B0] B 1080 does not go
             with it in flight. A call changes a predicate register only where it goes.
  e (10c0)   control: the call may go together with [!A0] BNOP, which then lands inside h1: the warning stays.

C6000LatchUntakenCallTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global b, e, h1, h2
            .sect ".text"
    b:
            STW     .D2T2   B3,*B15--[2]
            CMPEQ   .L2X    0,A4,B0
            MV      .L2     B0,B1
      [!B0] B       .S1     bx
      [B0]  B       .S1     h1
    ||[B1]  MVK     .L1     1,A0
    ||[!B1] MV      .D1     A6,A0
      [!A0] BNOP    .S1     by,3            ; in flight at bx
            ADDKPC  .S2     br,B3,0
    br:     STW     .D2T1   A4,*B14[1]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  64
    bx:
      [!A0] MVK     .S2     1,B0
    ||[A0]  CMPEQ   .L2X    4,A8,B0
      [!B0] B       .S1     bz
            MV      .L1     A8,A9
            NOP     4
            STW     .D2T1   A9,*B14[2]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    bz:     MV      .L1     A8,A4
    by:
      [!A0] BNOP    .S1     bu,4
      [A0]  B       .S1     h2
            NOP     4
            ADDKPC  .S2     bv,B3,0
    bv:     STW     .D2T1   A4,*B14[3]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    bu:     STW     .D2T1   A8,*B14[4]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    e:
            STW     .D2T2   B3,*B15--[2]
            CMPEQ   .L2X    0,A4,B0
            MV      .L2     B0,B1
      [!B0] B       .S1     ex
      [B0]  B       .S1     h1
    ||      MV      .D1     A6,A0
      [!A0] BNOP    .S1     ey,3            ; in flight at ex
            ADDKPC  .S2     er,B3,0
    er:     STW     .D2T1   A4,*B14[1]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  64
    ex:
      [!A0] MVK     .S2     1,B0
    ||[A0]  CMPEQ   .L2X    4,A8,B0
      [!B0] B       .S1     ez
            MV      .L1     A8,A9
            NOP     4
            STW     .D2T1   A9,*B14[2]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    ez:     MV      .L1     A8,A4
    ey:
      [!A0] BNOP    .S1     eu,4
      [A0]  B       .S1     h2
            NOP     4
            ADDKPC  .S2     ev,B3,0
    ev:     STW     .D2T1   A4,*B14[3]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    eu:     STW     .D2T1   A8,*B14[4]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    h1:     STW     .D2T1   A4,*B14[5]
            BNOP    .S2     B3,5
    h2:     STW     .D2T1   A4,*B14[6]
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00101A5A, 0x00800FDA, 0x30000810, 0x20003011, 0x4004A359, 0x501808F0, 0xD0216120,
    0x01810162, 0x023822F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
    0xD00000AB, 0xC0209A5A, 0x30000810, 0x04A00FD8, 0x00006000, 0x04B842F4, 0x01BC52E6, 0x00006000,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02200FD8, 0xD0098120, 0xC0002110, 0x00006000, 0x01850162, 0x023862F4, 0x01BC52E6, 0x00006000,
    0x008CA362, 0x043882F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00101A5A, 0x00800FDA, 0x30000810, 0x20001811, 0x001808F0, 0xD0216120, 0x01880162,
    0x023822F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0xD00000AB, 0xC0209A5A, 0x30000810, 0x04A00FD8, 0x00006000, 0x04B842F4, 0x01BC52E6, 0x00006000,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02200FD8, 0xD0098120, 0xC0000910, 0x00006000, 0x01850162, 0x023862F4, 0x01BC52E6, 0x00006000,
    0x008CA362, 0x043882F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
    0x0238A2F4, 0x008CA362, 0x0238C2F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
