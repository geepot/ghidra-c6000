#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A guarded switch whose middle case was made a function of its own, holding a second switch that only
a stored jump table recovers: its index is a plain argument that nothing bounds. Once the outer switch
is recovered, the case function is given back to the switch's function, and the stored table of the
inner switch must go along with it. Full-size words, no fetch packet headers. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000CaseFunctionSwitchTest.java prepare
declares g and the case function k1, and stores k1's table for the inner switch.

  g      1000  A1 = (a > 2) ; A3 = tbl ; B4 = 4a ; a > 2 returns a ; A3 = *(A3 + B4) ; B A3: the outer switch
  k0, k2 102c, 1068: return 10 or 12
  k1     1038  A3 = inner[c] ; B A3: the inner switch, no bound
  j0, j1 1050, 105c: return 20 or 21
  tbl    1400  k0, k1, k2 ; inner 1410: j0, j1

WORDS are the linked image's 32-bit words from 0x1000, which the toolchain stores in either byte order
with the same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian.

DATA are the words of the .switch section at 0x1400; the image is zero between the two. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A guarded switch whose middle case is a switch of its own, through a table loaded with an index
    ; nothing bounds: only a stored table can recover that one.
            .global g
            .sect ".text"
            .nocmp
    g:      CMPLTU  .L1     2,A4,A1         ; A1: index out of range
            MVKL    .S1     tbl,A3
            MVKH    .S1     tbl,A3
            SHL     .S2X    A4,2,B4         ; B4 = 4 * index
      [A1]  B       .S2     B3              ; out of range: return a
            NOP     5
            ADD     .L1X    A3,B4,A3        ; A3 = tbl + 4 * index
      [!A1] LDW     .D1T1   *A3,A3
            NOP     4
      [!A1] B       .S2X    A3              ; the outer switch
            NOP     5
    k0:     B       .S2     B3
            MVK     .S1     10,A4
            NOP     4
    k1:     MVKL    .S1     inner,A3        ; the middle case: a switch on c
            MVKH    .S1     inner,A3
            LDW     .D1T1   *+A3[A6],A3
            NOP     4
            B       .S2X    A3              ; the inner switch
            NOP     5
    j0:     B       .S2     B3
            MVK     .S1     20,A4
            NOP     4
    j1:     B       .S2     B3
            MVK     .S1     21,A4
            NOP     4
    k2:     B       .S2     B3
            MVK     .S1     12,A4
            NOP     4
            .sect   ".switch"
    tbl:    .word   k0, k1, k2
            .word   0
    inner:  .word   j0, j1"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00904BD8, 0x018A0028, 0x01800068, 0x02105CA2, 0x800C0362, 0x00008000, 0x01907078,
    0x918C0264, 0x00006000, 0x900C1362, 0x00008000, 0x000C0362, 0x02000528, 0x00006000,
    0x018A0828, 0x01800068, 0x018CCA64, 0x00006000, 0x000C1362, 0x00008000, 0x000C0362,
    0x02000A28, 0x00006000, 0x000C0362, 0x02000AA8, 0x00006000, 0x000C0362, 0x02000628,
    0x00006000,
]
DATA = [
    0x0000102C, 0x00001038, 0x00001068, 0x00000000, 0x00001050, 0x0000105C,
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
