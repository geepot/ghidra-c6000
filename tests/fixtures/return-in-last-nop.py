#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A return issued five cycles before a function's last instruction, a NOP 2, lands inside that NOP, and
the next function begins right behind it. Plain 32-bit fetch packets. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000ReturnInLastNopTest.java prepare declares
f and g.

  f     1000  f(a): saves A13, A10, calls h, link back to B3
        1014  LDW || B B3 (c0): the return, lands at c6
        101c  LDW ; ADD 1 ; MV ; MV (c1-c4): f returns a + 1
  t     102c  NOP 2 (c5-c6): the return lands at c6, inside it
  g     1030  the next function: calls w twice, returns
  h     104c  RETNOP B3,5 ; w 1050 RETNOP B3,5

The return lands in t on the only way in, so f's body should end with t, and f's C should make no call
to w.

WORDS are the linked image's 32-bit words from 0x1000, which the toolchain stores in either byte order
with the same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A return issued five cycles before the function's last instruction, a NOP 2, lands inside that NOP;
    ; the next function begins right behind it. Plain 32-bit fetch packets, no compact instructions.
            .global f, g
            .nocmp
            .sect ".text"
    f:      STW     .D2T1   A13,*B15--[2]
    ||      MV      .L1X    B3,A13
            STW     .D2T1   A10,*B15--[2]
            CALLP   .S2     h,B3
            MV      .L2X    A13,B3
            LDW     .D2T1   *++B15[2],A10   ; c0
    ||      B       .S2     B3              ; c0: the return, lands at c6
            LDW     .D2T1   *++B15[2],A13   ; c1
            ADD     .L1     1,A4,A4         ; c2
            MV      .L1     A4,A0           ; c3
            MV      .L1     A0,A4           ; c4
    t:      NOP     2                       ; c5-c6: the return lands at c6, inside it
    g:      STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     w,B3
            MVK     .S1     7,A4
            CALLP   .S2     w,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    h:      RETNOP  .S2     B3,5
    w:      RETNOP  .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x06BC54F5, 0x068C1FD8, 0x053C54F4, 0x10000992, 0x01B41FDA, 0x053C52E5, 0x000C0362,
    0x06BC52E4, 0x02102058, 0x00100FD8, 0x02000FD8, 0x00002000, 0x01BC54F6, 0x10000612,
    0x020003A8, 0x10000612, 0x01BC52E6, 0x00006000, 0x008CA362, 0x008CA362, 0x008CA362,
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
