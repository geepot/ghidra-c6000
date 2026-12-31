#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A masked write on a software loop's first pass, and an instruction that reads the register before the write has landed. It
sees the value from before. sm (0x1000) and sn (0x1048) each run an ILC-counted SPLOOP whose first packet holds an
SPMASKed MVK 0,B4 (SPRUFE8B 7.11) and MV B4,B6, in either order: all members of a packet read before any of them writes
(3.5). The loop then stores B6 and adds 1 to B4, and the first value stored is what B4 held before the loop, not 0. In sl
(0x1090) the masked write is a load into B4, and MV B4,B6 issues in its delay slots (3.4).

Expect: every loop goes back to its body and keeps the masked instruction in place. In sn, where the MV comes first,
nothing is wrong. In sm and sl the write, moved in front of the loop or held for a reader that runs on every pass, would
give a wrong value, so the MV (0x1020 and 0x10b4) has the C6000 Same-Packet Hazard warning. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000 with
--unused_section_elimination=off), no firmware bytes. C6000SploopMateTest.java declares the functions with
"prepare". Source:

                .global sm, sn, sl
                .sect ".text"
                .nocmp
    sm:         MV      .L2X    A6,B1
                MVC     .S2     B1,ILC
                MV      .L2X    A8,B4
                ADD     .L2X    A4,8,B0
                NOP     2
                SPLOOP  1
                SPMASK  S2
    ||          MVK     .S2     0,B4
    ||          MV      .L2     B4,B6
                NOP     4
                NOP     1
                SPKERNEL 0,0
    ||          STW     .D2T2   B6,*B0++
    ||          ADD     .S2     1,B4,B4
                NOP     5
                B       .S2     B3
                MV      .L1X    B6,A4
                NOP     4
    sn:         MV      .L2X    A6,B1
                MVC     .S2     B1,ILC
                MV      .L2X    A8,B4
                ADD     .L2X    A4,8,B0
                NOP     2
                SPLOOP  1
                SPMASK  S2
    ||          MV      .L2     B4,B6
    ||          MVK     .S2     0,B4
                NOP     4
                NOP     1
                SPKERNEL 0,0
    ||          STW     .D2T2   B6,*B0++
    ||          ADD     .S2     1,B4,B4
                NOP     5
                B       .S2     B3
                MV      .L1X    B6,A4
                NOP     4
    sl:         MV      .L2X    A6,B1
                MVC     .S2     B1,ILC
                MV      .L2X    A8,B4
                ADD     .L2X    A4,8,B0
                NOP     2
                SPLOOP  1
                SPMASK  D1
    ||          LDW     .D1T2   *A4,B4
                NOP     1
                MV      .L2     B4,B6
                NOP     3
                NOP     1
                SPKERNEL 0,0
    ||          STW     .D2T2   B6,*B0++
                NOP     5
                B       .S2     B3
                MV      .L1X    B4,A4
                NOP     4
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00981FDA, 0x068403A2, 0x02201FDA, 0x0011105A, 0x00002000, 0x00038000, 0x00230001, 0x0200002B,
    0x03100FDA, 0x00006000, 0x00000000, 0x00034001, 0x030036F7, 0x021021A2, 0x00008000, 0x000C0362,
    0x02181FD8, 0x00006000, 0x00981FDA, 0x068403A2, 0x02201FDA, 0x0011105A, 0x00002000, 0x00038000,
    0x00230001, 0x03100FDB, 0x0200002A, 0x00006000, 0x00000000, 0x00034001, 0x030036F7, 0x021021A2,
    0x00008000, 0x000C0362, 0x02181FD8, 0x00006000, 0x00981FDA, 0x068403A2, 0x02201FDA, 0x0011105A,
    0x00002000, 0x00038000, 0x00430001, 0x02100266, 0x00000000, 0x03100FDA, 0x00004000, 0x00000000,
    0x00034001, 0x030036F6, 0x00008000, 0x000C0362, 0x02101FD8, 0x00006000, 0x00000000, 0x00000000,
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
