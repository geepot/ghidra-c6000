#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch over 0 to 3 whose out-of-range flag is cleared, before the dispatch, on the predicate of an exit
branch that lands before the dispatch issues. Usage: IMAGE [be].

f(a, b): A2 = a > 3 (CMPLTU) and B0 = b == 0 (CMPEQ). [!B0] MVK 0,A2 clears the flag, and in the next packet
[!B0] B leaves to `leave` (77). B0 is unchanged between the two, and the condition register is tested at the
beginning of E1 for every instruction (SPRUFE8B 3.6, p. 77), so both run or neither. The branch lands before
the dispatch can issue (4.2.6, p. 594, Table 4-11), so where the dispatch runs, B0 was nonzero and A2 still
holds the guard: [A2] BNOP goes to dflt (99), and otherwise LDW *+B5[B6] and BNOP B4 dispatch through tbl
(1400: k0 .. k3, 10 + a). f returns 10 + a for a in 0 to 3 and b == 0, 99 for a > 3 and b == 0, 77 otherwise.

Controls, whose dispatch through the same table no guard bounds: g (1060) rewrites B0 between the clear and
the branch, so the clear may run where the branch does not go; h (1090) clears A2 under [A2], so where the
guard branch does not go the clear ran.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. The shape is one a compiled firmware image has.
C6000EarlyGuardSwitchTest.java prepare declares f, g and h.

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either byte
order. DATA are the words of the .switch section at 0x1400; the image is zero between the two. Linker command
file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A switch over 0..3 whose leave-of-range flag A2 is cleared under [!B0], the predicate of an exit
    ; branch that lands before the dispatch issues: where the dispatch runs, that branch was not taken,
    ; so B0 was nonzero and the clear did not run either.
            .global f, g, h
            .sect ".text"
            .nocmp
    f:      CMPLTU  .L1     3,A4,A2         ; A2: a leave of range
    ||      CMPEQ   .L2     0,B4,B0         ; B0: b == 0
      [!B0] MVK     .L1     0,A2            ; b != 0: clear the flag
      [!B0] B       .S1     leave             ; b != 0: leave (c1, lands at c7)
    ||      MV      .L2X    A4,B6           ; the index
      [A2]  BNOP    .S1     dflt,4          ; c2: leave of range (lands at c8)
    ||[!A2] MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5          ; c7
            LDW     .D2T2   *+B5[B6],B4     ; c8
            NOP     4
            BNOP    .S2     B4,5            ; c13: the dispatch
    k0:     BNOP    .S1     join,4
            MVK     .S1     10,A4
    k1:     BNOP    .S1     join,4
            MVK     .S1     11,A4
    k2:     BNOP    .S1     join,4
            MVK     .S1     12,A4
    k3:     BNOP    .S1     join,4
            MVK     .S1     13,A4
    dflt:   BNOP    .S1     join,4
            MVK     .S1     99,A4
    leave:    MVK     .S1     77,A4
    join:   BNOP    .S2     B3,5
    ; Control g: B0 is rewritten between the clear and the branch, so the clear may run where the branch does
    ; not go, and the dispatch is not bounded: no table.
    g:      CMPLTU  .L1     3,A4,A2
    ||      CMPEQ   .L2     0,B4,B0
      [!B0] MVK     .L1     0,A2
            MVK     .S2     1,B0            ; the branch below never goes
      [!B0] B       .S1     leave
    ||      MV      .L2X    A4,B6
      [A2]  BNOP    .S1     dflt,4
    ||[!A2] MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            LDW     .D2T2   *+B5[B6],B4
            NOP     4
            BNOP    .S2     B4,5
    ; Control h: the clear is predicated on the flag it clears, so where the guard branch does not go it ran:
    ; no table.
    h:      CMPLTU  .L1     3,A4,A2
      [A2]  MVK     .L1     0,A2
    ||      MV      .L2X    A4,B6
      [A2]  BNOP    .S1     dflt,4
    ||[!A2] MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            LDW     .D2T2   *+B5[B6],B4
            NOP     4
            BNOP    .S2     B4,5
            .sect   ".switch"
    tbl:    .word   k0, k1, k2, k3"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01106BD9, 0x00100A5A, 0x3100A358, 0x30000A91, 0x03101FDA, 0xA0138121, 0xB28A002A,
    0x0280006A, 0x0214CAE6, 0x00006000, 0x0090A362, 0x000E8120, 0x02000528, 0x000E8120,
    0x020005A8, 0x000E8120, 0x02000628, 0x00068120, 0x020006A8, 0x00068120, 0x020031A8,
    0x020026A8, 0x008CA363, 0x00000000, 0x01106BD9, 0x00100A5A, 0x3100A358, 0x000000AA,
    0x3FFFFE91, 0x03101FDA, 0xAFFB8121, 0xB28A002A, 0x0280006A, 0x0214CAE6, 0x00006000,
    0x0090A362, 0x01106BD8, 0xA100A359, 0x03101FDA, 0xAFF38121, 0xB28A002A, 0x0280006A,
    0x0214CAE6, 0x00006000, 0x0090A362, 0x00000000, 0x00000000, 0x00000000,
]
DATA = [
    0x0000102C, 0x00001034, 0x0000103C, 0x00001044,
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
