#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A masked write merged into its one masked reader when a packet mate reads the register and the reader stores
a byte. As sploop-save.py (ss at 0x1000, ii 4, B5 = B4 at cycle 1, B4 = B5 + 1 at cycle 3, masked MVK 0,B4 at
cycle 5), but the MVK's packet also holds MV B4,B6 (0x1034), which reads the old B4 on the hardware (SPRUFE8B
3.5), and the masked reader is STB B4,*A4 (0x103c), a read of B4's low byte. The MVK has no p-code in its
packet once merged, so nothing there is staged or warned about (C6000SamePacketHazardAnalyzer.movedAway).

Expect: the last instruction of the SPKERNEL packet (0x1040) flows back to the body's first packet (0x1018),
the bookmark names one merged write; ss's C stores the constant 0, calls cb (0x1068), counts across passes,
removes no block and has no same-packet hazard or in_ variable. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000 with
--unused_section_elimination=off), no firmware bytes. C6000SploopSaveTest.java declares ss and cb with
"prepare mate".

Source:

                .global ss, cb
                .sect ".text"
                .nocmp

    ; ss(p in A4, n in A6): *p = 0; returns n (cb(n) when n > 1).
    ss:         STW     .D2T2   B3,*B15--[8]
                MV      .L2X    A6,B1
                MVC     .S2     B1,ILC
                MVK     .L2     0,B4
                NOP     3
                SPLOOP  4
                NOP     1
                MV      .L2     B4,B5
                NOP     1
                ADD     .L2     1,B5,B4
                NOP     1
                SPMASK  S2
    ||          MVK     .S2     0,B4
    ||          MV      .D2     B4,B6
                SPMASK  D1
    ||          STB     .D1T2   B4,*A4
                SPKERNEL 0,0
                NOP     1
                CMPGT   .L2     B4,1,B0
         [!B0]  BNOP    .S1     SS_OUT,5
                MV      .L1X    B4,A4
                CALLP   .S2     cb,B3
    SS_OUT:     LDW     .D2T2   *++B15[8],B3
                NOP     4
                B       .S2     B3
                NOP     5

    cb:         STW     .D1T1   A4,*A10
                B       .S2     B3
                NOP     5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BD14F6, 0x00981FDA, 0x068403A2, 0x0200A35A, 0x00004000, 0x01838000, 0x00000000, 0x02900FDA,
    0x00000000, 0x0214205A, 0x00000000, 0x00230001, 0x0200002B, 0x031008F2, 0x00430001, 0x02100236,
    0x00034000, 0x00000000, 0x00102ADA, 0x3006A120, 0x02101FD8, 0x10000512, 0x01BD12E6, 0x00006000,
    0x000C0362, 0x00008000, 0x02280274, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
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
