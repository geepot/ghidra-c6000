#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch over 0 to 3 guarded by two branches on its out-of-range flag, whose dispatch, on the complementary
predicate, issues in the cycle the first lands, inside the second's delay window: C6000 Nested Branch Lifting
latches it, and its jump runs where it lands. Usage: IMAGE [be].

f(a): A1 = a > 3 (CMPLTU). [A1] B d1 issues at c1 and lands at c7, [A1] B d2 at c3 and lands at c9, so out of
range d1 runs two cycles and d2 returns 99 (SPRUFE8B 4.2.6, p. 594, Table 4-11). [!A1] LDW *+B5[B6] reads the
entry of tbl (1400: k0 .. k3, 10 + a), and [!A1] B B4 issues at c7 (3.6, p. 77: one of the two ways goes) and
lands at c13. f returns 10 + a for a in 0 to 3 and 99 otherwise.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. The shape is one a compiled firmware image has.
C6000LatchedSwitchTest.java prepare declares f.

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either byte
order. DATA are the words of the .switch section at 0x1400; the image is zero between the two. Linker command
file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A switch over 0..3 guarded by two branches on the out-of-range flag: the dispatch, on the complementary
    ; predicate, issues in the cycle the first lands, and the second lands in the dispatch's own delay window.
            .global f
            .sect ".text"
            .nocmp
    f:      CMPLTU  .L1     3,A4,A1         ; c0: A1: a out of range
    ||      MV      .L2X    A4,B6           ; the index
    ||      MVKL    .S2     tbl,B5
      [A1]  B       .S1     d1              ; c1: lands at c7
    ||      MVKH    .S2     tbl,B5
      [!A1] LDW     .D2T2   *+B5[B6],B4     ; c2: the entry, usable at c7
      [A1]  B       .S1     d2              ; c3: lands at c9
            NOP     3                       ; c4-c6
      [!A1] B       .S2     B4              ; c7: the dispatch
            NOP     5                       ; c8-c12
    k0:     BNOP    .S1     join,4
            MVK     .S1     10,A4
    k1:     BNOP    .S1     join,4
            MVK     .S1     11,A4
    k2:     BNOP    .S1     join,4
            MVK     .S1     12,A4
    k3:     BNOP    .S1     join,4
            MVK     .S1     13,A4
    d1:     MVK     .S1     98,A4           ; out of range: c7-c8 here, then d2 lands
            NOP     5
    d2:     MVK     .S1     99,A4
    join:   BNOP    .S2     B3,5
            .sect   ".switch"
    tbl:    .word   k0, k1, k2, k3"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00906BD9, 0x03101FDB, 0x028A002A, 0x80000911, 0x0280006A, 0x9214CAE6, 0x80000A10,
    0x00004000, 0x90100362, 0x00008000, 0x000D8120, 0x02000528, 0x000D8120, 0x020005A8,
    0x000D8120, 0x02000628, 0x00058120, 0x020006A8, 0x02003128, 0x00008000, 0x020031A8,
    0x008CA362, 0x00000000, 0x00000000,
]
DATA = [
    0x00001028, 0x00001030, 0x00001038, 0x00001040,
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
