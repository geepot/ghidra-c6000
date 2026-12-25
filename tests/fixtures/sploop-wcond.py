#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A SPLOOPW loop whose condition register also guards its loads goes back while that register holds. sw (0x1000) sets B2 = 1, runs [B2] SPLOOPW (on while B2 != 0, SPRUFE8B 7.10.2) with [B2] LDB
reading the next byte, and the iteration that reads a zero clears B2; B10 counts the bytes, and sw calls cb
(0x1068) when B10 > 1. The back edge tests B2, so the call is reachable; with the body run once B10 was at most
1 and the decompiler removed the call. The [B2] guards before B2's write in a pass always hold (B2 is 1 where the loop
starts and nonzero at every later pass start), so C6000 Predicate Drops leaves them out: the loaded byte is no merge
with the register's value from before the function (in_A2).

Expect: the last instruction of the SPKERNEL packet (0x1038) flows back to the body's first packet
(0x1018); sw's C calls cb, counts across passes, removes no block and has no in_. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000 with
--unused_section_elimination=off), no firmware bytes. C6000SploopWcondTest.java declares the
functions with "prepare". Source:

    ; A SPLOOPW loop whose condition register also guards its loads: B2 = 1 before the loop, [B2] SPLOOPW goes on
    ; while B2 != 0 (SPRUFE8B 7.10.2), [B2] LDB loads the next byte, and the iteration that loads a zero clears B2.
    ; B10 counts the bytes up to and including the zero. ii = 1, dynamic length 11: B2 is written 4 cycles before
    ; the end of the iteration that clears it, so the hardware's exit sample sees that iteration's write.
                .global sw, cb
                .sect ".text"
                .nocmp

    ; sw(p in A4): n = bytes up to and including the first zero; if (n > 1) cb(n); return n.
    sw:         STW     .D2T2   B3,*B15--[8]
                STW     .D2T2   B10,*+B15[2]
                MV      .L1     A4,A6
                MVK     .S2     1,B2
                MVK     .L2     0,B10
         [B2]   SPLOOPW 1
         [B2]   LDB     .D1T1   *A6++,A2
                NOP     4
                CMPEQ   .L2X    A2,0,B1
         [B1]   MVK     .S2     0,B2
    ||   [B2]   ADD     .D2     1,B10,B10
                NOP     2
                NOP
                SPKERNEL 0,0
    ||          MV      .L1     A2,A7
                NOP     1
                CMPGT   .L2     B10,1,B0
         [!B0]  BNOP    .S1     SW_OUT,5
                MV      .L1X    B10,A4
                CALLP   .S2     cb,B3
    SW_OUT:     MV      .L1X    B10,A4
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
    0x01BD14F6, 0x053C42F6, 0x03100FD8, 0x010000AA, 0x0500A35A, 0x6003E000, 0x61183624, 0x00006000,
    0x00881A5A, 0x4100002B, 0x65282942, 0x00002000, 0x00000000, 0x00034001, 0x03880FD8, 0x00000000,
    0x00282ADA, 0x3004A120, 0x02281FD8, 0x10000512, 0x02281FD8, 0x053C42E6, 0x01BD12E6, 0x00006000,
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
