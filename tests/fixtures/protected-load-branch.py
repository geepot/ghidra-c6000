#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch dispatched from a protected-load fetch packet: with the header's PROT bit, four NOP cycles follow
each load (SPRUFE8B 3.10.2.2), whatever its predicate, so [!A0] LDW of the case address has landed when the next
packet, the BNOP to it, reads the register: k is a switch, not a branch to the table's own address. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes; the
word at 0x103c is replaced by the header E0100000 (all 32-bit slots, PROT set), checked with TI dis6x.
C6000ProtectedLoadBranchTest.java prepare declares k.

  tbl   1000  c0, c1, c2
  k     1020  a < 3 ? tbl[a]() : 0; the LDW at 1030, the BNOP at 1034, the header at 103c
  c0-c2 1044, 104c, 1054 set 10, 11, 12; dflt 105c sets 0; join 1060 returns

Source:

                .global k
                .sect ".text"
                .nocmp
    tbl:        .word   c0, c1, c2                  ; 0x1000, before k: nothing runs on into it
                .align  32
    k:          MVKL    .S1     tbl,A3
    ||          CMPLTU  .L1     2,A4,A0             ; out of range
                MVKH    .S1     tbl,A3
    || [A0]     B       .S2     dflt
       [!A0]    LDW     .D1T1   *+A3[A4],A3         ; 0x1030: protected, lands before the next packet
                BNOP    .S2X    A3,5                ; 0x1034
                NOP
                NOP
                NOP                                 ; 0x103c: the header
    c0:         BNOP    .S1     join,4
                MVK     .L1     10,A4
    c1:         BNOP    .S1     join,4
                MVK     .L1     11,A4
    c2:         BNOP    .S1     join,4
                MVK     .L1     12,A4
    dflt:       MVK     .L1     0,A4
    join:       BNOP    .S2     B3,5
"""
from pathlib import Path
import struct
import sys

HEADER = (0x103C, 0xE0100000)

WORDS = [
    0x00001044, 0x0000104C, 0x00001054, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01880029, 0x00104BD8, 0x01800069, 0xC0000792, 0xD18C8A64, 0x008CB362, 0x00000000, 0x00000000,
    0x00000000, 0x00088120, 0x0228A358, 0x00088120, 0x022CA358, 0x00088120, 0x0230A358, 0x0200A358,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
