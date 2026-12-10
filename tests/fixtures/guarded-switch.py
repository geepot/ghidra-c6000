#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch over 0 to 4 whose guard takes two branches on the out-of-range flag: the first lands one cycle
before the dispatch would issue, on a NOP 1 in front of case 0, and the second lands on the join one
cycle later. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000GuardedSwitchTest.java prepare declares f.

  f     1000  CMPLTU 4,A4,A1 (A1: out of range) ; MVKL tbl,A3
        1008  [A1] B o1 || MVKH tbl,A3 (c0, lands at c6)
        1010  [A1] B join || MVK 99,B5 (c1, lands at c7)
        1018  [!A1] LDW *+A3[A4],A3 (c2) ; MVK 1,A0 ; NOP ; [A1] MVK 0,A0 ; NOP (c3-c6)
        102c  BNOP A3,5 (c7): the dispatch through tbl (1400: k0 .. k4)
  o1    1030  NOP 1: out of range, c6 here, then join lands at c7
  k0-k4 1032  B5 = 10 + case, then to join
  join  1050  return B5

f(i) returns 10 + i for i in 0 to 4 and 99 otherwise. Its C should have no path into bad data.

WORDS are the linked image's 32-bit words from 0x1000, which the toolchain stores in either byte order
with the same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian.

DATA are the words of the .switch section at 0x1400; the image is zero between the two. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A switch over 0..4 whose guard takes two branches on the out-of-range flag: the first lands one cycle
    ; before the dispatch would issue, on a NOP 1 in front of the last case, the second on the join one cycle
    ; later. The cases lie in reverse order: the last right behind that NOP, the first falling into the join.
            .global f
            .sect ".text"
    f:      CMPLTU  .L1     4,A4,A1         ; A1: index out of range
            MVKL    .S1     tbl,A3
      [A1]  B       .S2     o1              ; c0: lands at c6 on o1
    ||      MVKH    .S1     tbl,A3
      [A1]  B       .S1     join            ; c1: lands at c7 on join
    ||      MVK     .S2     99,B5
      [!A1] LDW     .D1T1   *+A3[A4],A3     ; c2
            MVK     .L1     1,A0            ; c3
            NOP     1                       ; c4
      [A1]  MVK     .L1     0,A0            ; c5
            NOP     1                       ; c6
            BNOP    .S2     A3,5            ; c7: the dispatch
    o1:     NOP     1                       ; out of range: c6 here, then join lands at c7
    k4:     BNOP    .S1     join,4
            MVK     .S2     14,B5
    k3:     BNOP    .S1     join,4
            MVK     .S2     13,B5
    k2:     BNOP    .S1     join,4
            MVK     .S2     12,B5
    k1:     BNOP    .S1     join,4
            MVK     .S2     11,B5
    k0:     MVK     .S2     10,B5
    join:   BNOP    .S2     B3,4
            MV      .L1X    B5,A4
            .sect   ".switch"
    tbl:    .word   k0, k1, k2, k3, k4"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00908BD8, 0x018A0028, 0x80000613, 0x01800068, 0x80000A11, 0x028031AA, 0x918C8A64,
    0x0004A358, 0x00000000, 0x8000A358, 0x00000000, 0x008CB362, 0x860A0C6E, 0x860ACA93,
    0x860AAA93, 0xEE008000, 0x0280062A, 0x00048120, 0x028005AA, 0x0280052A, 0x008C8362,
    0x02141FD8, 0x00000000, 0x00000000,
]
DATA = [
    0x0000104C, 0x00001044, 0x0000103A, 0x00001036, 0x00001032,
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
