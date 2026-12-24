#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch over 3 to 5 whose table is bounded by two signed compares, not by one unsigned one. Usage: IMAGE [be].

f(a) returns 77 for a > 9, 99 for a in 6 to 9, 55 for a < 3 and 10 + a for a in 3 to 5 (cases k3 .. k5 through
tbl, 1140). CMPGT compares signed (SPRUFE8B 3.12 CMPGT). The upper bound: [!A1] CMPGT a,5,A0 runs where the path
goes on, because [A1] B leave lands before it matters (4.2.6) and the condition register is tested at the
beginning of E1 for every instruction (3.6); [A0] B leaves to dflt, and [A0] MVK 1,B1 keeps the jump into the
dispatch from going too. The same packet as that compare writes 9 into A6, ahead of it in the listing; a
packet reads its operands before any result lands (3.4), so the compare reads 5. The lower bound: CMPGT 3,a,B1,
and [!B1] BNOP jumps into the dispatch, which reads tbl[a - 3] (SHL a,2; ADDK -12) and branches to it. So the
dispatch runs only for a in 3 to 5.

f has a looser upper bound too (a > 9, [A1] B leave), and behind tbl are four more code pointers (another
table's): the tightest pair bounds the table, so they are no cases.

Controls with the same dispatch and no upper bound on the index: g (1084) compares A5, not the index, in both
upper compares; h (10e0) runs its tight one under [!A2], a flag nothing on the path decides, and its loose one
reads A5.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000, the table in .text
behind the code), no firmware bytes. The shape is one a compiled firmware image has: a decision tree of signed
compares around a table dispatch. C6000SignedRangeSwitchTest.java prepare declares f, g and h.

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either byte order.

Source:

            .global f, g, h
            .sect ".text"
            .nocmp
    f:      MVK     .S1     9,A8
    ||      MVK     .L1     0,A0
            CMPGT   .L1     A4,A8,A1        ; a > 9
      [A1]  B       .S2     leave
    ||[!A1] MVK     .S1     5,A6            ; hi
      [!A1] MVK     .S1     9,A6            ; lands after the packet: the compare reads 5 (SPRUFE8B 3.4)
    ||[!A1] CMPGT   .L1     A4,A6,A0        ; a > 5 (runs where the path goes on)
    ||[!A1] MVK     .S2     3,B5            ; lo
            NOP     4                       ; [A1] B leave lands here
            CMPGT   .L2X    B5,A4,B1        ; 3 > a
    ||[A0]  B       .S1     dflt
      [A0]  MVK     .L2     1,B1            ; above the range: no jump into the dispatch
      [!B1] BNOP    .S1     disp,3
      [!B1] MVKL    .S2     tbl,B4
      [!B1] MVKH    .S2     tbl,B4
            MVK     .S1     55,A4           ; below the range (B1), or above (dflt landed before)
            BNOP    .S2     B3,5
    disp:   SHL     .S1     A4,2,A3
            ADDK    .S1     -12,A3
            ADD     .L1X    A3,B4,A3
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    k3:     BNOP    .S2     B3,4
            MVK     .S1     13,A4
    k4:     BNOP    .S2     B3,4
            MVK     .S1     14,A4
    k5:     BNOP    .S2     B3,4
            MVK     .S1     15,A4
    dflt:   BNOP    .S2     B3,4
            MVK     .S1     99,A4
    leave:  BNOP    .S2     B3,4
            MVK     .S1     77,A4
    ; Control g: the upper compares read A5, not the index A4: the table has no upper bound.
    g:      MVK     .S1     9,A8
    ||      MVK     .L1     0,A0
            CMPGT   .L1     A5,A8,A1
      [A1]  B       .S2     leave
    ||[!A1] MVK     .S1     5,A6
      [!A1] CMPGT   .L1     A5,A6,A0
    ||[!A1] MVK     .S2     3,B5
            NOP     4
            CMPGT   .L2X    B5,A4,B1
    ||[A0]  B       .S1     dflt
      [A0]  MVK     .L2     1,B1
      [!B1] BNOP    .S1     gdisp,3
      [!B1] MVKL    .S2     tbl,B4
      [!B1] MVKH    .S2     tbl,B4
            MVK     .S1     55,A4
            BNOP    .S2     B3,5
    gdisp:  SHL     .S1     A4,2,A3
            ADDK    .S1     -12,A3
            ADD     .L1X    A3,B4,A3
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    ; Control h: the tight upper compare runs under [!A2], A2 an input no branch decides (where A2 is nonzero, A0
    ; stays 0); the loose one reads A5.
    h:      MVK     .S1     9,A8
    ||      MVK     .L1     0,A0
            CMPGT   .L1     A5,A8,A1
      [A1]  B       .S2     leave
    ||[!A1] MVK     .S1     5,A6
      [!A2] CMPGT   .L1     A4,A6,A0
    ||[!A1] MVK     .S2     3,B5
            NOP     4
            CMPGT   .L2X    B5,A4,B1
    ||[A0]  B       .S1     dflt
      [A0]  MVK     .L2     1,B1
      [!B1] BNOP    .S1     hdisp,3
      [!B1] MVKL    .S2     tbl,B4
      [!B1] MVKH    .S2     tbl,B4
            MVK     .S1     55,A4
            BNOP    .S2     B3,5
    hdisp:  SHL     .S1     A4,2,A3
            ADDK    .S1     -12,A3
            ADD     .L1X    A3,B4,A3
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
            .align  32                      ; the table in .text (asmfix links only .text), behind the code
    tbl:    .word   k3, k4, k5
            .word   leave, leave, leave, leave  ; the next table: code pointers, not cases of f"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x040004A9, 0x0000A358, 0x00A088F8, 0x80000F93, 0x930002A8, 0x930004A9, 0x901888F9, 0x928001AA,
    0x00006000, 0x0090B8FB, 0xC0000A90, 0xC084A35A, 0x50096120, 0x5208A02A, 0x5200006A, 0x02001BA8,
    0x008CA362, 0x01904CA0, 0x01FFFA50, 0x01907078, 0x018C0264, 0x00006000, 0x008CB362, 0x008C8362,
    0x020006A8, 0x008C8362, 0x02000728, 0x008C8362, 0x020007A8, 0x008C8362, 0x020031A8, 0x008C8362,
    0x020026A8, 0x040004A9, 0x0000A358, 0x00A0A8F8, 0x8FFFFF93, 0x930002A8, 0x9018A8F9, 0x928001AA,
    0x00006000, 0x0090B8FB, 0xCFFFFA90, 0xC084A35A, 0x50096120, 0x5208A02A, 0x5200006A, 0x02001BA8,
    0x008CA362, 0x01904CA1, 0x00000000, 0x01FFFA50, 0x01907078, 0x018C0264, 0x00006000, 0x008CB362,
    0x040004A9, 0x0000A358, 0x00A0A8F8, 0x8FFFF393, 0x930002A8, 0xB01888F9, 0x928001AA, 0x00006000,
    0x0090B8FB, 0xCFFFEE90, 0xC084A35A, 0x50086120, 0x5208A02A, 0x5200006A, 0x02001BA8, 0x008CA362,
    0x01904CA0, 0x01FFFA50, 0x01907078, 0x018C0264, 0x00006000, 0x008CB362, 0x00000000, 0x00000000,
    0x0000105C, 0x00001064, 0x0000106C, 0x0000107C, 0x0000107C, 0x0000107C, 0x0000107C, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(4 * len(WORDS))
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
