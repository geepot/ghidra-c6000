#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A nest of branches behind a branch whose delay slots hold a predicated load of a protected fetch packet.
With the header's PROT bit, four NOP cycles follow each load (SPRUFE8B 3.10.2.2), whatever its predicate: the
TI assembler folds "[A0] LDW" and the NOP 4 written after it into that bit. The branch's window is complete, so
the nest behind it is lifted, and the branch to the switch's dispatch runs with its delay slots, the table's load
among them. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes; the
word at 0x103c is replaced by the header E0100000 (all 32-bit slots, PROT set), checked with TI dis6x.
C6000ProtectedLoadWindowTest.java prepare declares k and j.

  k   1020  flag ? switch (*word) { 0, 1, 2: 10, 11, 12; 5: 13; 6: 14; else 0 } : 0; the load at 102c
  j   10e0  the control: the same, with the NOP 4 written out and no header

Source:

            .global k, j
            .sect ".text"
            .nocmp
    tbl:    .word   c0, c1, c2, 0, 0, 0, 0
            MV      .L2     B4,B0                   ; padding of the packet before k
            ; k: 1020
    k:      MV      .L2     B4,B0
            NOP
       [!B0] B      .S1     dflt
       [ B0] LDW    .D1T1   *A4[0],A4               ; protected: runs 5 cycles, the branch lands behind them
            CMPLTU  .L1     2,A4,A0
    ||      CMPEQ   .L2X    5,A4,B1
    ||      MVKL    .S1     tbl,A3
            NOP                                     ; 103c: the header
       [ B1] B      .S2     five
    ||      CMPEQ   .L2X    6,A4,B2
    ||      MVKH    .S1     tbl,A3
    ||      MV      .L1     A4,A5
            NOP
       [!A0] B      .S2     disp                    ; issues in that branch's delay slots
       [ B2] B      .S2     six                     ; and one in the window of that one
            NOP     3
       [!A0] LDW    .D1T1   *+A3[A5],A3             ; its last delay slot: the table load
            MVK     .L1     0,A4
            BNOP    .S2     B3,5
    disp:   NOP     4
            BNOP    .S2X    A3,5
    c0:     BNOP    .S1     join,4
            MVK     .L1     10,A4
    c1:     BNOP    .S1     join,4
            MVK     .L1     11,A4
    c2:     BNOP    .S1     join,4
            MVK     .L1     12,A4
    six:    MVK     .L1     14,A4
            NOP     5
            BNOP    .S1     join,5
    five:   MVK     .L1     13,A4
            NOP     5
            BNOP    .S1     join,5
    dflt:   MVK     .L1     0,A4
    join:   BNOP    .S2     B3,5
            .align  32
    tbj:    .word   d0, d1, d2, 0, 0, 0, 0, 0
    j:      MV      .L2     B4,B0
       [!B0] B      .S1     dfltj
       [ B0] LDW    .D1T1   *A4[0],A4
            NOP     4
            CMPLTU  .L1     2,A4,A0
    ||      CMPEQ   .L2X    5,A4,B1
    ||      MVKL    .S1     tbj,A3
       [ B1] B      .S2     fivej
    ||      CMPEQ   .L2X    6,A4,B2
    ||      MVKH    .S1     tbj,A3
    ||      MV      .L1     A4,A5
            NOP
       [!A0] B      .S2     dispj
       [ B2] B      .S2     sixj                     ; and one in the window of that one
            NOP     3
       [!A0] LDW    .D1T1   *+A3[A5],A3
            MVK     .L1     0,A4
            BNOP    .S2     B3,5
    dispj:  NOP     4
            BNOP    .S2X    A3,5
    d0:     BNOP    .S1     joinj,4
            MVK     .L1     10,A4
    d1:     BNOP    .S1     joinj,4
            MVK     .L1     11,A4
    d2:     BNOP    .S1     joinj,4
            MVK     .L1     12,A4
    sixj:   MVK     .L1     14,A4
            NOP     5
            BNOP    .S1     joinj,5
    fivej:  MVK     .L1     13,A4
            NOP     5
            BNOP    .S1     joinj,5
    dfltj:  MVK     .L1     0,A4
    joinj:  BNOP    .S2     B3,5
"""
from pathlib import Path
import struct
import sys

HEADER = (0x103C, 0xE0100000)

WORDS = [
    0x00001074, 0x0000107C, 0x00001084, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00100FDA,
    0x00100FDA, 0x00000000, 0x30001090, 0x22100264, 0x00104BD9, 0x0090BA5B, 0x01880028, 0x00000000,
    0x40000B13, 0x0110DA5B, 0x01800069, 0x02900FD8, 0x00000000, 0xD0000592, 0x60000992, 0x00004000,
    0xD18CAA64, 0x0200A358, 0x008CA362, 0x00006000, 0x008CB362, 0x00128120, 0x0228A358, 0x00128120,
    0x022CA358, 0x000A8120, 0x0230A358, 0x0238A358, 0x00008000, 0x000AA120, 0x0234A358, 0x00008000,
    0x0002A120, 0x0200A358, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00001130, 0x00001138, 0x00001140, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00100FDA, 0x30001010, 0x22100264, 0x00006000, 0x00104BD9, 0x0090BA5B, 0x01886028, 0x40000E93,
    0x0110DA5B, 0x01800069, 0x02900FD8, 0x00000000, 0xD0000512, 0x60000912, 0x00004000, 0xD18CAA64,
    0x0200A358, 0x008CA362, 0x00006000, 0x008CB362, 0x00118120, 0x0228A358, 0x00118120, 0x022CA358,
    0x00098120, 0x0230A358, 0x0238A358, 0x00008000, 0x0009A120, 0x0234A358, 0x00008000, 0x0009A120,
    0x0200A358, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    words = list(WORDS)
    words[(HEADER[0] - 0x1000) // 4] = HEADER[1]
    Path(sys.argv[1]).write_bytes(b"".join(struct.pack(endian + "I", word) for word in words))


if __name__ == "__main__":
    main()
