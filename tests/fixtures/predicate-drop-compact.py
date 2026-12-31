#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Predicate drops of a predicated 16-bit MVK (SPRUFE8B G.3, Figure G-3, the only predicated compact form that
is not a branch): as predicate-drop-window.py, but the compact pair at 0x1038 is [A0] MVK.L1 1,A1 || MV.S1
A12,A6, the fall-through writes A1 (MVK 0,A1) before PD_T reads it, and PD_T adds A1 into A8. Where A0 is
zero nothing reads the old A1, so its predicate goes too (c6000_compact.sinc: a c_drop form of the compact
MVK; C6000Guards.compactPredicate): eight drops, 0x1038 among them. Usage: IMAGE [be].

Hand-written assembly as in predicate-drop-window.py; 0x1038 is the halfword cl6x 8.5.0 --compress encodes
for [A0] MVK.L1 1,A1 (0x28E6, checked with TI dis6x), 0x103c the header E8001000. No firmware bytes.
C6000PredicateDropTest.java declares pd and cb with "prepare-compact".

Source:

                .global pd, cb
                .sect ".text"
                .nocmp

    ; pd(p in A4, k in B4, q in A6)
    pd:         STW     .D2T2   B3,*B15--[8]
                MVK     .S1     100,A3
                CMPEQ   .L1X    A3,B4,A0
                MVK     .S2     0,B16
                MVK     .S2     0,B5                ; puts the branch's packet at 0x1014..0x101f
         [A0]   B       .S1     PD_T                ; 0x1014
    ||   [A0]   MV      .L1     A6,A19
    ||   [A0]   ADD     .L2X    1,A6,B19
         [A0]   ADD     .L1     2,A6,A18            ; 0x1020
    ||   [A0]   ADD     .S2X    3,A6,B18
    ||          MV      .L2X    A6,B28
    ||          MVK     .S1     0,A26
         [A0]   ADD     .L1     4,A6,A17            ; 0x1030
         [A0]   MV      .L2X    A6,B20              ; 0x1034
                NOP     1                           ; 0x1038: the compact pair
                NOP     1                           ; 0x103c: the header (no cycle once patched)
         [A0]   ADD     .S2X    5,A6,B17            ; 0x1040, the window's last cycle
                MV      .L1     A4,A19              ; 0x1044, the fall-through
    ||          MVK     .L2     0,B19
    ||          MVK     .S1     0,A18
    ||          MVK     .S2     0,B18
                MVK     .L1     0,A17
    ||          MVK     .L2     0,B20
    ||          MVK     .S2     0,B17
    ||          MVK     .S1     0,A1
    PD_T:       MV      .L1     A19,A4
    ||          MV      .L2     B19,B4
                MV      .L1     A18,A6
    ||          MV      .L2     B18,B6
    ||          ADD     .S1     A17,A1,A8
                ADD     .L2     B20,B17,B8
                CALLP   .S2     cb,B3
                LDW     .D2T2   *++B15[8],B3
                NOP     4
                B       .S2     B3
                NOP     5

    cb:         STW     .D1T1   A4,*A10
    ||          STW     .D2T2   B4,*B10
                STW     .D1T1   A6,*+A10[1]
    ||          STW     .D2T2   B6,*+B10[1]
                STW     .D1T1   A8,*+A10[2]
    ||          STW     .D2T2   B8,*+B10[2]
                B       .S2     B3
                NOP     5
"""
from pathlib import Path
import struct
import sys
import compact_order

compact_order.big_endian_on_exit()

COMPACT = (0x1038,)  # its two halves are 16-bit slots, first slot in the low half

WORDS = [
    0x01BD14F6, 0x01803228, 0x00107A78, 0x0800002A, 0x0280002A, 0xC0000C91, 0xC9980FD9, 0xC998305A,
    0xC9184059, 0xC91871A3, 0x0E181FDB, 0x0D000028, 0xC8988058, 0xCA181FDA, 0xC60E28E6, 0xE8001000,
    0xC898B1A2, 0x09900FD9, 0x0980A35B, 0x09000029, 0x0900002A, 0x0880A359, 0x0A00A35B, 0x0880002B,
    0x00800028, 0x024C0FD9, 0x024C0FDA, 0x03480FD9, 0x03480FDB, 0x040621E0, 0x0446807A, 0x10000612,
    0x01BD12E6, 0x00006000, 0x000C0362, 0x00008000, 0x02280275, 0x022802F6, 0x03282275, 0x032822F6,
    0x04284275, 0x042842F6, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(4 * len(WORDS))
    for index, word in enumerate(WORDS):
        address = 0x1000 + 4 * index
        if address in COMPACT:  # slots in execution order, one halfword per address (compact_order)
            struct.pack_into(endian + "HH", image, 4 * index, word & 0xFFFF, word >> 16)
        else:
            struct.pack_into(endian + "I", image, 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
