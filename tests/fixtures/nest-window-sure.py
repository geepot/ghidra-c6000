#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A loop's unconditional loop-back B L carries a call B g in its first delay slot, and another function
h starts right behind the window. Native disassembly leaves the window undecoded, so the planner
decodes it itself. The loop-back always lands behind the window's last instruction (SPRUFE8B 3.4,
4.2.6): nothing comes in between, so that landing is sure and the code never falls into h.
Compact fetch packets. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000NestWindowSureTest.java prepare declares
f, g and h.

  f     1000  B13 = link ; A10 = 2 ; B g (the first call, lands behind L)
  L     100c  ADDKPC ret,B3,0: both calls to g land behind it
  ret   1010  A10 -= 1 ; B3 = B13 ; [!A1] return when A10 is 0
        1020  B L (c0, lands behind 102c's NOP 3) ; 1024 B g (c1, lands behind L) ; 1028 A4 = 7
  h     1030  returns 99 ; g 1040 returns

WORDS are the linked image's 32-bit words from 0x1000, which the toolchain stores in either byte order
with the same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A loop whose unconditional loop-back carries a call in its first delay slot, and another function
    ; right behind the window. Native disassembly leaves the window undecoded.
            .global f, g, h
            .sect ".text"
    f:      MV      .S2     B3,B13
            MVK     .S1     2,A10
            B       .S1     g               ; the first call, lands behind L
            NOP     4
    L:      ADDKPC  .S2     ret,B3,0        ; both calls to g land behind this
    ret:    SUB     .L1     A10,1,A10
            MV      .L1     A10,A1
            MV      .S2     B13,B3
      [!A1] BNOP    .S2     B3,5            ; the loop's exit
            B       .S1     L               ; c0: the loop-back, lands behind the NOP 3
            B       .S1     g               ; c1: a call in its window, lands behind L's ADDKPC
            MVK     .S1     7,A4            ; c2
            NOP     3                       ; c3-c5: the loop-back lands here, always
    h:      MVK     .S1     99,A4
            BNOP    .S2     B3,5
            .align  32
    g:      RETNOP  .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x068C06A2, 0x05000128, 0x6C6E080A, 0x01840162, 0x052BE058, 0x668F2506, 0x908CA362,
    0xE4808000, 0x0FFFFD90, 0x00000410, 0x020003A8, 0x00004000, 0x020031A8, 0x008CA362,
    0x00000000, 0x00000000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000,
]
DATA = [

]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x400 + 4 * len(DATA) if DATA else 4 * len(WORDS))
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    for index, word in enumerate(DATA):
        struct.pack_into(endian + "I", image, 0x400 + 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
