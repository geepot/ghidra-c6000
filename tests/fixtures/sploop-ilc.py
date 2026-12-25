#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An ILC-counted software-pipelined loop is lifted as a loop, in the exact and the analysis language. si
(0x1000) loads n into ILC four cycles before a SPLOOP (SPRUFE8B 7.4.3), zeroes B10 with a masked MVK on the
first pass (SPMASK, 7.11), adds 1 to B10 in the SPKERNEL packet, and calls cb (0x106c) when B10 > 1. The
loop runs n times, so B10 = n and the call is reachable; with the body run once B10 was the constant 1
and the decompiler removed the call. The masked MVK commutes with the body before it, so it moves to the
SPLOOP packet (c_spmoved) and B10 gets no loop-carried choice.

Expect: the last instruction of the SPKERNEL packet (0x103c) flows back to the body's first packet
(0x1020); si's C calls cb and removes no block. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000 with
--unused_section_elimination=off), no firmware bytes. C6000SploopIlcTest.java declares the
functions with "prepare". Source:

    ; A count kept only by an ILC-counted SPLOOP (SPRUFE8B 7.4.3): the loop runs n times (n = A6, loaded into ILC
    ; four cycles before the SPLOOP) and B10 counts its iterations from a masked MVK 0 on the first pass
    ; (SPMASK, 7.11), so B10 = n on the hardware and the call to cb under B10 > 1 is reachable.
    ; A p-code view that runs the body once makes B10 the constant 1. ii = 1, dynamic length 7.
                .global si, cb
                .sect ".text"
                .nocmp

    ; si(p in A4, n in A6): copies n words, counting them in B10; if (B10 > 1) cb(B10); return B10.
    si:         STW     .D2T2   B3,*B15--[8]
                STW     .D2T2   B10,*+B15[2]
                MV      .L2X    A6,B1
                MVC     .S2     B1,ILC
                MV      .L1     A4,A1
                ADD     .L2X    A4,8,B0
                NOP     2
                SPLOOP  1
                SPMASK  S2
    ||          LDW     .D1T1   *A1++,A2
    ||          MVK     .S2     0,B10
                NOP     4
                MV      .L2X    A2,B2
                SPKERNEL 0,0
    ||          STW     .D2T2   B2,*B0++
    ||          ADD     .S2     1,B10,B10
                NOP     1
                CMPGT   .L2     B10,1,B0
         [!B0]  BNOP    .S1     SI_OUT,5
                MV      .L1X    B10,A4
                CALLP   .S2     cb,B3
    SI_OUT:     MV      .L1X    B10,A4
                LDW     .D2T2   *+B15[2],B10
                LDW     .D2T2   *++B15[8],B3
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
    0x01BD14F6, 0x053C42F6, 0x00981FDA, 0x068403A2, 0x00900FD8, 0x0011105A, 0x00002000, 0x00038000,
    0x00230001, 0x01043665, 0x0500002A, 0x00006000, 0x01081FDA, 0x00034001, 0x010036F7, 0x052821A2,
    0x00000000, 0x00282ADA, 0x3005A120, 0x02281FD8, 0x10000592, 0x02281FD8, 0x053C42E6, 0x01BD12E6,
    0x00006000, 0x000C0362, 0x00008000, 0x02280274, 0x000C0362, 0x00008000, 0x00000000, 0x00000000,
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
