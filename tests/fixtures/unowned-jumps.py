#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build code that functions jump to and no function owns. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000UnownedJumpsTest.java then sets the bodies and runs
the analyzer. TI cl6x 8.5.0.LTS words (-mv6740 --no_compress), SPRUFE8B 4.2.6:

  1000 f1   1010 f2   1020 g2   1030 f3   1040 f4   1090 f5   10c0 f7   10e0 f8
       each  [B0] B.S1 u ; NOP 5 ; B.S2 B3 ; NOP 5       (g2 goes to u2 too)
  1050 u1   ADDK 1,A4 ; B B3 ; NOP 5                     only f1 jumps here
  105c u2   ADDK 2,A4 ; B B3 ; NOP 5                     f2 and g2 jump here
  1068 u3   STW B3,*B15--[2] ; ADDK 3,A4 ; LDW ; NOP 4 ; B B3 ; NOP 5    saves its link
  1080 u4   ADDK 4,A4                                    falls into h4, a function
  1084 h4   ADDK 5,A4 ; B B3 ; NOP 5
  10a0 c5   B.S1 u5 ; ADDKPC r5,B3,4                     calls u5
  10a8 r5   B B3 ; NOP 5
  10b0 u5   ADDK 6,A4 ; B B3 ; NOP 5                     f5 jumps here
  10d0 u7   ADDK 7,A4 ; B B3 ; NOP 5                     f7 jumps here; the test names 10d4
  10f0 u8   ADDK 8,A4 ; B B3 ; NOP 5                     f8 jumps here and, the test says, calls it
"""
from pathlib import Path
import struct
import sys

WORDS = [
    0x20000a10, 0x00008000, 0x000c0362, 0x00008000, 0x20000b90, 0x00008000, 0x000c0362, 0x00008000,
    0x20000790, 0x00008000, 0x000c0362, 0x00008000, 0x20000910, 0x00008000, 0x000c0362, 0x00008000,
    0x20000810, 0x00008000, 0x000c0362, 0x00008000, 0x020000d0, 0x000c0362, 0x00008000, 0x02000150,
    0x000c0362, 0x00008000, 0x01bc54f6, 0x020001d0, 0x01bc52e6, 0x00006000, 0x000c0362, 0x00008000,
    0x02000250, 0x020002d0, 0x000c0362, 0x00008000, 0x20000610, 0x00008000, 0x000c0362, 0x00008000,
    0x00000210, 0x01828162, 0x000c0362, 0x00008000, 0x02000350, 0x000c0362, 0x00008000, 0x00000000,
    0x20000210, 0x00008000, 0x000c0362, 0x00008000, 0x020003d0, 0x000c0362, 0x00008000, 0x00000000,
    0x20000210, 0x00008000, 0x000c0362, 0x00008000, 0x02000450, 0x000c0362, 0x00008000, 0x00000000,
]

if len(sys.argv) not in (2, 3) or len(sys.argv) == 3 and sys.argv[2] != "be":
    raise SystemExit("Usage: unowned-jumps.py IMAGE [be]")
Path(sys.argv[1]).parent.mkdir(parents=True, exist_ok=True)
Path(sys.argv[1]).write_bytes(struct.pack((">" if len(sys.argv) == 3 else "<") + f"{len(WORDS)}I", *WORDS))
print("UNOWNED_JUMPS_FIXTURE_OK")
