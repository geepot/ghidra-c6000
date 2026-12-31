#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch bounded by two signed compares, whose index a predicated load brings in a protected fetch packet.
Usage: IMAGE [be].

f(p) switches over *p in 3 to 5 through tbl (1000): [A1] LDW loads the index into A5, and the packets behind it compare
A5 with 5 and with 3. The fetch packet's header has its PROT bit set: four NOP cycles follow each load (SPRUFE8B
3.10.2.2), so the compares read the loaded word, the one the table is read with. The load is predicated; where it does
not run it writes nothing, so either way nothing of it is in flight behind its packet. The dispatch (106c) has the three
cases k3, k4 and k5 (10e0, 10e8, 10f0), not the two code pointers behind them.

g (1080) is f with a header without PROT: there the load lands four cycles later (4.2.5), the compares read the A5 from
before it, and nothing bounds the word the table is read with: no cases at 10cc (control).

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes; the words at
103c and 109c are replaced by the headers E0100000 (all 32-bit slots, PROT) and E0000000. The shape is one a compiled
firmware image has. C6000SignedRangeSwitchTest.java "prepare protected" declares f and g.

Source:

                .global f, g
                .sect ".text"
                .nocmp
    tbl:        .word   k3, k4, k5, f, g        ; 1000; behind the cases two more code pointers
                .align  32
    f:          MV      .L1     A4,A1
                MVK     .S1     0,A5
         [!A1]  B       .S1     fdflt
         [A1]   LDW     .D1T1   *A4[0],A5       ; protected in f: lands before the next packet
                CMPLT   .L1     5,A5,A0         ; index > 5
         [A0]   B       .S1     fdflt
    ||          CMPGT   .L1     3,A5,A2         ; 3 > index
                NOP                             ; the header
         [A0]   MVK     .S1     1,A2
         [!A2]  BNOP    .S1     fdisp,3
         [!A2]  MVKL    .S1     tbl,A3
         [!A2]  MVKH    .S1     tbl,A3
                MVK     .S1     55,A4
                BNOP    .S2     B3,5
    fdisp:      SHL     .S1     A5,2,A6
                ADDK    .S1     -12,A6
                ADD     .L1     A3,A6,A3
                LDW     .D1T1   *A3[0],A3
                NOP     4
                BNOP    .S2X    A3,5
    fdflt:      BNOP    .S2     B3,4
                MVK     .S1     99,A4
                .align  32
    g:          MV      .L1     A4,A1
                MVK     .S1     0,A5
         [!A1]  B       .S1     gdflt
         [A1]   LDW     .D1T1   *A4[0],A5       ; protected in f: lands before the next packet
                CMPLT   .L1     5,A5,A0         ; index > 5
         [A0]   B       .S1     gdflt
    ||          CMPGT   .L1     3,A5,A2         ; 3 > index
                NOP                             ; the header
         [A0]   MVK     .S1     1,A2
         [!A2]  BNOP    .S1     gdisp,3
         [!A2]  MVKL    .S1     tbl,A3
         [!A2]  MVKH    .S1     tbl,A3
                MVK     .S1     55,A4
                BNOP    .S2     B3,5
    gdisp:      SHL     .S1     A5,2,A6
                ADDK    .S1     -12,A6
                ADD     .L1     A3,A6,A3
                LDW     .D1T1   *A3[0],A3
                NOP     4
                BNOP    .S2X    A3,5
    gdflt:      BNOP    .S2     B3,4
                MVK     .S1     99,A4
                .align  32
    k3:         BNOP    .S2     B3,4
                MVK     .S1     13,A4
    k4:         BNOP    .S2     B3,4
                MVK     .S1     14,A4
    k5:         BNOP    .S2     B3,4
                MVK     .S1     15,A4
"""

from pathlib import Path
import struct
import sys

HEADERS = {0x103C: 0xE0100000, 0x109C: 0xE0000000}

WORDS = [
    0x000010E0, 0x000010E8, 0x000010F0, 0x00001020, 0x00001080, 0x00000000, 0x00000000, 0x00000000,
    0x00900FD8, 0x02800028, 0x90000A10, 0x82900264, 0x0014AAD8, 0xC0000A11, 0x011468D8, 0x00000000,
    0xC10000A8, 0xB0066120, 0xB1880028, 0xB1800068, 0x02001BA8, 0x008CA362, 0x03144CA0, 0x037FFA50,
    0x01986078, 0x018C0264, 0x00006000, 0x008CB362, 0x008C8362, 0x020031A8, 0x00000000, 0x00000000,
    0x00900FD8, 0x02800028, 0x90000A10, 0x82900264, 0x0014AAD8, 0xC0000A11, 0x011468D8, 0x00000000,
    0xC10000A8, 0xB0066120, 0xB1880028, 0xB1800068, 0x02001BA8, 0x008CA362, 0x03144CA0, 0x037FFA50,
    0x01986078, 0x018C0264, 0x00006000, 0x008CB362, 0x008C8362, 0x020031A8, 0x00000000, 0x00000000,
    0x008C8362, 0x020006A8, 0x008C8362, 0x02000728, 0x008C8362, 0x020007A8, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    words = [HEADERS.get(0x1000 + 4 * index, word) for index, word in enumerate(WORDS)]
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(words)}I", *words))


if __name__ == "__main__":
    main()
