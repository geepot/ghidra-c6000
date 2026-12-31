#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A software-pipelined loop issued right after another loop's SPKERNEL packet is lifted as a loop. sb
(0x1000) copies n words with an ILC-counted SPLOOP, then issues a SPLOOPD one cycle after that loop's
SPKERNEL packet, with its ILC written in its own packet (SPRUFE8B 7.5.1). No branch is in flight there,
but the delay-window check walked back 5 cycles into the earlier loop's SPKERNEL, which has no fixed cycle
count, and refused the second loop: its masked MVK 0 and ADD 1 ran once, so B10 was the constant 1 and the
call to cb (0x1084) under B10 > 1 was gone. An earlier loop's packets now count one cycle each (a lower
bound: it runs at least its listed first pass).

Expect: the last instruction of the second SPKERNEL packet (0x1054) flows back to that body's first packet
(0x1040); sb's C calls cb, counts across passes and removes no block. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000 with
--unused_section_elimination=off), no firmware bytes. C6000SploopB2bTest.java declares the
functions with "prepare". Source:

    ; Back-to-back loops: a SPLOOPD issued one cycle after the previous loop's SPKERNEL packet, with its ILC
    ; written in its own packet (SPRUFE8B 7.5.1, Table 7-4). No branch is in flight, but the window check
    ; walking back 5 cycles meets the previous loop's SPKERNEL, which has no fixed cycle count, and refuses.
    ; The second loop counts its iterations in B10 from a masked MVK 0 (SPMASK, 7.11); cb runs under B10 > 1.
                .global sb, cb
                .sect ".text"
                .nocmp

    ; sb(p in A4, n in A6): copies n words, then counts the passes of a second loop in B10 (ILC = n,
    ; SPLOOPD with ii 1: n + 4, Table 7-4); if (B10 > 1) cb(B10); return B10.
    sb:         STW     .D2T2   B3,*B15--[8]
                STW     .D2T2   B10,*+B15[2]
                MV      .L2X    A6,B1
                MVC     .S2     B1,ILC
                MV      .L1     A4,A1
                ADD     .L2X    A4,8,B0
                NOP     2
                SPLOOP  1
                LDW     .D1T1   *A1++,A2
                NOP     4
                MV      .L2X    A2,B2
                SPKERNEL 0,0
    ||          STW     .D2T2   B2,*B0++
                MV      .L2X    A6,B1
                SPLOOPD 1
    ||          MVC     .S2     B1,ILC
                SPMASK  S2
    ||          MVK     .S2     0,B10
                NOP     2
                NOP
                SPKERNEL 0,0
    ||          ADD     .S2     1,B10,B10
                NOP     1
                CMPGT   .L2     B10,1,B0
         [!B0]  BNOP    .S1     SB_OUT,5
                MV      .L1X    B10,A4
                CALLP   .S2     cb,B3
    SB_OUT:     MV      .L1X    B10,A4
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
    0x01043664, 0x00006000, 0x01081FDA, 0x00034001, 0x010036F6, 0x00981FDA, 0x0003A001, 0x068403A2,
    0x00230001, 0x0500002A, 0x00002000, 0x00000000, 0x00034001, 0x052821A2, 0x00000000, 0x00282ADA,
    0x3003A120, 0x02281FD8, 0x10000492, 0x02281FD8, 0x053C42E6, 0x01BD12E6, 0x00006000, 0x000C0362,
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
