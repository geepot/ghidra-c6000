#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a callee that sums eleven arguments, the last from the stack. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000AbiStackIlcTest.java prepare declares the
function. Words from asm6x 8.5.0 (-mv6400+), no firmware bytes:

  1000     LDW.D2T1  *+B15[1],A0       ; the eleventh argument, at SP+4
  1004  || ADD.L1X   A4,B4,A4
  1008  || ADD.L2X   B6,A6,B4
  100c     ADD.L1X   A8,B8,A6
  1010  || ADD.L2X   B10,A10,B6
  1014     ADD.L1X   A12,B12,A8
  1018  || ADD.L2X   B4,A4,B8
  101c     ADD.L1X   A6,B6,A6
  1020     B.S2      B3
  1024     ADD.L1X   A8,B8,A8
  1028     ADD.L1    A6,A8,A4
  102c     ADD.L1    A4,A0,A4
  1030     NOP 2

f returns the sum of its eleven arguments. It reads all ten register arguments
too: the decompiler drops a stack argument behind two or more unused registers.

Arguments after the tenth are on the stack from SP+4 (SPRAB89B 3.3; SPRU187U 7.4.1).
The test also checks that the calling conventions keep ILC and RILC (SPRAB89B 3.2;
SPRU187U Table 7-2).
"""

from pathlib import Path
import struct
import sys

WORDS = [0x003C22E5, 0x02109079, 0x0218D07A, 0x03211079, 0x0329507A, 0x04319079,
         0x0410907A, 0x0318D078, 0x000C0362, 0x04211078, 0x0220C078, 0x02008078,
         0x00002000]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x40)
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
