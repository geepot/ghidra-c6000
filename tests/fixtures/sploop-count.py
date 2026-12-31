#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A software-pipelined loop is lifted as a loop, not as one pass through its body. sc (0x1000) counts
in B10 the iterations of a SPLOOPW loop (SPRUFE8B Example 7-7 shape: MVK -1,B10 before the loop, ADD
1,B10,B10 in the SPKERNEL packet) and calls cb (0x1064) when the count is above zero. With the body run
once the count was the constant 0: the decompiler removed the call to cb as unreachable and sc returned
0. A SPLOOPW loop runs while its condition holds (SPRUFE8B 7.10.2): [A0] with A0 = n counting down, so the
count is n and the call is reachable. The back edge tests A0, in both languages.

Expect: the last instruction of the SPKERNEL packet (0x1034) flows back to the body's first packet
(0x101c); sc's C calls cb and removes no block. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000 with
--unused_section_elimination=off), no firmware bytes. C6000SploopCountTest.java declares the
functions with "prepare". Source:

    ; A count kept only by a SPLOOPW loop (SPRUFE8B Example 7-7 shape): [A0] SPLOOPW goes on while A0 != 0
    ; (7.10.2), A0 = n counts down, so the loop runs n times (n = A6 >= 1) and B10 counts its iterations: B10 = n
    ; on the hardware and the call to cb under B10 > 0 is reachable. A p-code view that runs the body once
    ; makes B10 the constant 0. ii = 1, dynamic length 7 (the MV reads A2 the cycle its load lands).
                .global sc, cb
                .sect ".text"
                .nocmp

    ; sc(p in A4, n in A6): copies n words, counting them in B10; if (B10 > 0) cb(B10); return B10.
    sc:         STW     .D2T2   B3,*B15--[8]
                STW     .D2T2   B10,*+B15[2]
                MV      .L1     A6,A0
                MV      .L1     A4,A1
                ADD     .L2X    A4,8,B0
                MVK     .L2     -1,B10
          [A0]  SPLOOPW 1
                LDW     .D1T1   *A1++,A2
                SUB     .S1     A0,1,A0
                NOP     3
                MV      .L2X    A2,B2
                SPKERNEL 0,0
    ||          STW     .D2T2   B2,*B0++
    ||          ADD     .S2     1,B10,B10
                NOP     1
                CMPGT   .L2     B10,0,B0
         [!B0]  BNOP    .S1     SC_OUT,5
                MV      .L1X    B10,A4
                CALLP   .S2     cb,B3
    SC_OUT:     MV      .L1X    B10,A4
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
    0x01BD14F6, 0x053C42F6, 0x00180FD8, 0x00900FD8, 0x0011105A, 0x057CA35A, 0xC003E000, 0x01043664,
    0x0003E1A0, 0x00004000, 0x01081FDA, 0x00034001, 0x010036F7, 0x052821A2, 0x00000000, 0x00280ADA,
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
