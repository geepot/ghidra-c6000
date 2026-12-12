#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A walk over a table of routines whose base the linker set to -1 (there is no table). The base is
compared with -1 and the walk skipped, so the load from the base never runs, but its address is the
last byte of the address space. The walk calls each routine with two branches a cycle apart: one back
to the ADDKPC that sets the link, one to the routine. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000EmptyTableWalkTest.java prepare declares f.

  f     1000  saves B3, B10 ; A3 = -1 ; A0 = (A3 == -1)
        1010  [A0] BNOP done,1 ; [!A0] LDW *A3,A0 (never runs) ; NOP 3 ; B10 = A3
        1020  [!A0] BNOP done,5 || B0 = A0 ; BNOP B0,4 (the first routine)
  loop  1028  ADDKPC next,B3,0: each routine returns to next
  next  102c  LDW *++B10[1],B0 ; NOP 4 ; [B0] B loop ; [B0] B B0 ; NOP 4
  done  1044  restores B10, B3 ; returns

f should decompile, without bad data: a load that cannot run should not stop it.

WORDS are the linked image's 32-bit words from 0x1000, which the toolchain stores in either byte order
with the same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A walk over a table of routines whose base the linker set to -1 (no table): the base is compared with
    ; -1 and the walk skipped, so the load from the base never runs, but it reads the last byte of memory.
    ; The walk calls each routine with two branches: one back to the ADDKPC that sets the link, one to the
    ; routine, landing a cycle apart.
            .global f
            .sect ".text"
    f:      STW     .D2T2   B3,*B15--[2]
            STW     .D2T2   B10,*B15--[2]
            MVK     .S1     -1,A3
            MVKH    .S1     0xffff0000,A3   ; A3 = -1: no table
            CMPEQ   .L1     -1,A3,A0
      [A0]  BNOP    .S1     done,1
      [!A0] LDW     .D1T1   *A3,A0
            NOP     3
            MV      .L2X    A3,B10
      [!A0] BNOP    .S1     done,5
    ||      MV      .L2X    A0,B0
            BNOP    .S2     B0,4            ; the first routine, lands at c6
    loop:   ADDKPC  .S2     next,B3,0       ; c5: it returns to next
    next:   LDW     .D2T2   *++B10[1],B0
            NOP     4
      [B0]  B       .S1     loop            ; k: lands at k+6 on the ADDKPC
      [B0]  B       .S2     B0              ; k+1: the next routine, lands at k+7
            NOP     4
    done:   LDW     .D2T2   *++B15[2],B10
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x357731F7, 0x01FFFFA8, 0x01FFFFE8, 0x000FEA58, 0xC0222120, 0xD00C0264, 0x55C74C6E,
    0xE8200000, 0xD012A121, 0x806F1047, 0x01830162, 0x002832E6, 0x00006000, 0x20000110,
    0x20000362, 0xE0400000, 0x00006000, 0x053C52E6, 0x01BC52E6, 0x00006000, 0x008CA362,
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
