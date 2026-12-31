#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Predicated MVK/MVKH addresses whose low half alone lies outside memory (SPRUFE8B MVK, MVKH). Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000MinAbsoluteReferenceTest.java prepare declares f and an uninitialized
block at 0x10000-0x1ffff. Words are TI asm6x 8.5.0 output (-mv6740), listed by dis6x:

  1000 f  CMPEQ 0,A4,B0 ; NOP
          [B0] MVK 0x0100,B4 ; [B0] MVKH 0x10000,B4       B4 = 0x00010100
          [B0] MVK 0xfffff100,A5 ; [B0] MVKH 0x10000,A5   A5 = 0x0001f100
          [B0] LDW *B4,B6 ; [B0] LDW *A5,A6               references to 00010100 and 0001f100 only
          B B3 ; NOP 5

The constant walk follows each predicate on its own, so one of its paths runs the MVK and skips the MVKH; the
load's low-half targets 0x100 and 0xfffff100 lie below the lowest block or as near the top of the space.
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00101A5A, 0x00000000, 0x2200802A, 0x220000EA, 0x22F88028, 0x228000E8, 0x231002E6, 0x23140264,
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
