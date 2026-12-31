#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A masked write that the hardware's later iterations never see is merged into its one masked reader. ss
(0x1000) runs an ILC-counted SPLOOP, ii 4, of B5 = B4 (cycle 1) and B4 = B5 + 1 (cycle 3), so B4 ends at n;
on the first pass a masked MVK 0,B4 (cycle 5) and a masked STW B4,*A4 (cycle 6) store a zero (SPRUFE8B 7.7,
7.11). On the hardware the MVK lands after iteration 1 read B4 and iteration 1's ADD writes B4 before
anything else reads it, so only the STW sees the zero. Run in listed order, the first pass showed the zero to
pass 1 and B4 ended at n - 1. Now the MVK runs in the STW's first-pass block, B4 saved before and restored
after (c_spsave, c6000_sprename, c6000_sprestore).

Expect: the last instruction of the SPKERNEL packet (0x103c) flows back to the body's first packet (0x1018),
the bookmark names one merged write; ss's C stores the constant 0, calls cb (0x1064), counts across passes and
removes no block. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000 with
--unused_section_elimination=off), no firmware bytes. C6000SploopSaveTest.java declares the
functions with "prepare". Source:

    ; A masked write the later iterations never see (SPRUFE8B 7.7, 7.11): an ILC-counted SPLOOP, ii = 4, runs
    ; n iterations of B5 = B4 (cycle 1) and B4 = B5 + 1 (cycle 3), so each iteration reads the B4 of the one
    ; before and B4 ends at n. On the first pass a masked MVK 0,B4 (cycle 5) and a masked STW B4 (cycle 6) store
    ; a zero: on the hardware the MVK lands after iteration 1 read B4 (cycle 5) and iteration 1's ADD (cycle 7)
    ; writes B4 again before anything else reads it, so only the STW sees the zero. A lift that runs the first
    ; pass in order shows the zero to pass 1 and B4 ends at n - 1. cb runs under B4 > 1.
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
                SPMASK  D1
    ||          STW     .D1T2   B4,*A4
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
                NOP     5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BD14F6, 0x00981FDA, 0x068403A2, 0x0200A35A, 0x00004000, 0x01838000, 0x00000000, 0x02900FDA,
    0x00000000, 0x0214205A, 0x00000000, 0x00230001, 0x0200002A, 0x00430001, 0x02100276, 0x00034000,
    0x00000000, 0x00102ADA, 0x3005A120, 0x02101FD8, 0x10000492, 0x01BD12E6, 0x00006000, 0x000C0362,
    0x00008000, 0x02280274, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
