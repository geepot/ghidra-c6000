#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch over 0 to 3 whose index, a clobber of it and a write that lowers its guard sit on copies of an exit
branch's flag. Usage: IMAGE [be].

f(a, b): B0 = b == 0, and MV copies it to B2 and A1 one packet before [B0] B leaves to `leave` (77). That
branch lands before the dispatch can issue (SPRUFE8B 4.2.6, p. 594, Table 4-11), so where the dispatch runs it
was not taken: B0 was zero at its E1, where the condition register is tested (3.6, p. 77), and B2 and A1, copied
from that same B0 and unchanged since, were zero too. So [!B2] MV sets the index B6 = a, [A1] ADD does not
clobber it, [B2] MVK 0,B0 does not lower the guard [!B0] CMPLTU 3,B16,B0, and [B0] B goes to dflt (99) for a > 3;
otherwise LDW *+B5[B6] and BNOP B4 dispatch through tbl (1400: k0 .. k3, 10 + a). f returns 10 + a for a in 0
to 3 and b != 0, 99 for a > 3 and b != 0, 77 for b == 0.

Controls, whose dispatch through the same table no guard bounds: g (1074) rewrites B0 between the copies and the
exit branch, so the copies need not be zero where the dispatch runs; h (10c0) rewrites the copy B2 after the
exit branch, so [B2] MVK may lower the guard where the dispatch runs; i (1108) makes the copy B2 under [A2],
and where it does not run B2 still holds 1.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. The shape is one a compiled firmware image has.
C6000CopiedFlagSwitchTest.java prepare declares f, g, h and i.

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either byte
order. DATA are the words of the .switch section at 0x1400; the image is zero between the two. Linker command
file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A switch over 0..3 whose index, clobber and guard sit on copies of an exit branch's flag: where the
    ; dispatch runs, that branch was not taken, so its flag and both copies were zero.
            .global f, g, h, i
            .sect ".text"
            .nocmp
    f:      CMPEQ   .L2     0,B4,B0         ; B0: b == 0, the exit flag
    ||      MV      .S2X    A4,B16          ; the switch value
    ||      MVK     .D2     0,B6            ; the index starts at 0
            MV      .L2     B0,B2           ; copies of the exit flag
    ||      MV      .L1X    B0,A1
      [B0]  B       .S1     leave           ; c2: b == 0 leaves (lands at c8)
      [!B0] CMPLTU  .L2     3,B16,B0        ; c3: a past 3, only where B0 was zero
    ||[!B2] MV      .S2     B16,B6          ; the index, only where B2 was zero
      [B2]  MVK     .S2     0,B0            ; c4: lowers the guard, only where B2 was set
    ||[A1]  ADD     .L2     B16,B16,B6      ; clobbers the index, only where A1 was set
      [B0]  B       .S1     dflt            ; c5: past 3 (lands at c11)
    ||[!B0] MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            NOP     4
            LDW     .D2T2   *+B5[B6],B4     ; c11
            NOP     4
            BNOP    .S2     B4,5            ; c16: the dispatch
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
    leave:  MVK     .S1     77,A4
    join:   BNOP    .S2     B3,5
    ; Control g: B0 is rewritten between the copies and the exit branch, so the copies need not be zero where
    ; the dispatch runs: the guard may be lowered, no table.
    g:      CMPEQ   .L2     0,B4,B0
    ||      MV      .S2X    A4,B16
    ||      MVK     .D2     0,B6
            MV      .L2     B0,B2
    ||      MV      .L1X    B0,A1
            CMPEQ   .L2     1,B4,B0         ; B0 rewritten
      [B0]  B       .S1     leave
      [!B0] CMPLTU  .L2     3,B16,B0
    ||[!B2] MV      .S2     B16,B6
      [B2]  MVK     .S2     0,B0
    ||[A1]  ADD     .L2     B16,B16,B6
      [B0]  B       .S1     dflt
    ||[!B0] MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            NOP     4
            LDW     .D2T2   *+B5[B6],B4
            NOP     4
            BNOP    .S2     B4,5
    ; Control h: the copy B2 is rewritten after the exit branch, so [B2] may run where the dispatch does: no table.
    h:      CMPEQ   .L2     0,B4,B0
    ||      MV      .S2X    A4,B16
    ||      MVK     .D2     0,B6
            MV      .L2     B0,B2
    ||      MV      .L1X    B0,A1
      [B0]  B       .S1     leave
            MV      .L2     B4,B2           ; B2 rewritten
      [!B0] CMPLTU  .L2     3,B16,B0
    ||[!B2] MV      .S2     B16,B6
      [B2]  MVK     .S2     0,B0
    ||[A1]  ADD     .L2     B16,B16,B6
      [B0]  B       .S1     dflt
    ||[!B0] MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            NOP     4
            LDW     .D2T2   *+B5[B6],B4
            NOP     4
            BNOP    .S2     B4,5
    ; Control i: the copy B2 is predicated, and where it does not run B2 still holds 1, so [B2] MVK may lower the
    ; guard where the dispatch runs: no table.
    i:      MVK     .L2     1,B2
            CMPEQ   .L2     0,B4,B0
    ||      MV      .S2X    A4,B16
    ||      MVK     .D2     0,B6
    ||      CMPEQ   .L1     0,A6,A2         ; A2: c == 0
      [A2]  MV      .L2     B0,B2           ; the copy, only where c == 0
    ||      MV      .L1X    B0,A1
      [B0]  B       .S1     leave
      [!B0] CMPLTU  .L2     3,B16,B0
    ||[!B2] MV      .S2     B16,B6
      [B2]  MVK     .S2     0,B0
    ||[A1]  ADD     .L2     B16,B16,B6
      [B0]  B       .S1     dflt
    ||[!B0] MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            NOP     4
            LDW     .D2T2   *+B5[B6],B4
            NOP     4
            BNOP    .S2     B4,5
            .sect   ".switch"
    tbl:    .word   k0, k1, k2, k3"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00100A5B, 0x081016A3, 0x03000042, 0x01000FDB, 0x00801FD8, 0x20000D90, 0x30406BDB,
    0x734006A2, 0x6000002B, 0x8342007A, 0x20000891, 0x328A002A, 0x0280006A, 0x00006000,
    0x0214CAE6, 0x00006000, 0x0090A362, 0x000C8120, 0x02000528, 0x000C8120, 0x020005A8,
    0x000C8120, 0x02000628, 0x000C8120, 0x020006A8, 0x00048120, 0x020031A8, 0x020026A8,
    0x008CA362, 0x00100A5B, 0x081016A3, 0x03000042, 0x01000FDB, 0x00801FD9, 0x00000000,
    0x00102A5A, 0x2FFFFD90, 0x30406BDB, 0x734006A2, 0x6000002B, 0x8342007A, 0x2FFFF891,
    0x328A002A, 0x0280006A, 0x00006000, 0x0214CAE6, 0x00006000, 0x0090A362, 0x00100A5B,
    0x081016A3, 0x03000042, 0x01000FDB, 0x00801FD8, 0x2FFFF590, 0x01100FDA, 0x30406BDB,
    0x734006A2, 0x6000002B, 0x8342007A, 0x2FFFF091, 0x328A002A, 0x0280006A, 0x00006000,
    0x0214CAE6, 0x00006000, 0x0090A362, 0x0104A35A, 0x00100A5B, 0x081016A3, 0x03000043,
    0x01180A58, 0xA1000FDB, 0x00801FD8, 0x2FFFE990, 0x30406BDB, 0x734006A2, 0x6000002B,
    0x8342007A, 0x2FFFE891, 0x328A002A, 0x0280006A, 0x00006000, 0x0214CAE6, 0x00006000,
    0x0090A362, 0x00000000, 0x00000000, 0x00000000,
]
DATA = [
    0x00001044, 0x0000104C, 0x00001054, 0x0000105C,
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
