#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A loop in a branch's delay window keeps what the window runs, and the loop stays a loop. sl (0x1000)
issues [A0] B SL_OUT (A0 = n == 0) 3 cycles before a SPLOOP, with MVK 7,B10 in its delay slots, so the
branch lands in the third cycle of the loop's first pass; a landing while the loop buffer is active idles
it (SPRUFE8B 7.14, Example 7-16). On that path sl returns 7: body cycles 0 and 1 run, the masked MVK 0,B10
at cycle 2 does not. Otherwise the loop runs n times and B10 = n, with cb (0x107c) under B10 > 1. Before,
the window builder stopped at the SPLOOP (no fixed cycle count) and the branch was lifted at issue,
dropping MVK 7 (sl returned a value from before the function), and the loop was refused. Now a SPLOOP or
SPMASK packet counts one cycle and the window runs through the first pass up to ii cycles; the masked MVK
stays in place (moving it to the SPLOOP packet would make the n == 0 path return 0).

Expect: the last instruction of the SPKERNEL packet (0x104c) flows back to the body's first packet
(0x102c), the masked MVK is kept; sl's C returns 7, calls cb, counts across passes, removes no block and
has no in_ or unaff_. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000 with
--unused_section_elimination=off), no firmware bytes. C6000SploopLandTest.java declares the
functions with "prepare". Source:

    ; A loop in a branch's delay window (SPRUFE8B Example 7-16): [A0] B skips the loop when n == 0, issued 3
    ; cycles before the SPLOOP, so it lands in the body's third cycle; a landing while the loop buffer is
    ; active idles it (7.14). On that path body cycles 0 and 1 run, the masked MVK 0 at cycle 2 does not, and
    ; B10 keeps the 7 set before the loop. Otherwise the loop runs n times and B10 = n (MVK 0 on the first
    ; pass, ADD 1 per iteration). A lift that moves the masked MVK up to the SPLOOP packet returns 0 for n == 0.
    ; ii = 2 >= the 2 cycles run before the landing, so no later iteration has started there.
                .global sl, cb
                .sect ".text"
                .nocmp

    ; sl(p in A4, n in A6): n == 0: return 7. Else copies n words, B10 = n; if (B10 > 1) cb(B10); return B10.
    sl:         STW     .D2T2   B3,*B15--[8]
                STW     .D2T2   B10,*+B15[2]
                MV      .L2X    A6,B1
                MVC     .S2     B1,ILC
                MV      .L1     A4,A1
                ADD     .L2X    A4,8,B0
                CMPEQ   .L1     A6,0,A0
         [A0]   B       .S1     SL_OUT
                MVK     .L2     7,B10
                NOP     1
                SPLOOP  2
                LDW     .D1T1   *A1++,A2
                NOP     1
                SPMASK  S2
    ||          MVK     .S2     0,B10
                NOP     2
                MV      .L2X    A2,B2
                SPKERNEL 0,0
    ||          STW     .D2T2   B2,*B0++
    ||          ADD     .S2     1,B10,B10
                NOP     1
                CMPGT   .L2     B10,1,B0
         [!B0]  BNOP    .S1     SL_OUT,5
                MV      .L1X    B10,A4
                CALLP   .S2     cb,B3
    SL_OUT:     MV      .L1X    B10,A4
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
    0x01BD14F6, 0x053C42F6, 0x00981FDA, 0x068403A2, 0x00900FD8, 0x0011105A, 0x00180A58, 0xC0000C90,
    0x051CA35A, 0x00000000, 0x00838000, 0x01043664, 0x00000000, 0x00230001, 0x0500002A, 0x00002000,
    0x01081FDA, 0x00034001, 0x010036F7, 0x052821A2, 0x00000000, 0x00282ADA, 0x3009A120, 0x02281FD8,
    0x10000392, 0x02281FD8, 0x053C42E6, 0x01BD12E6, 0x00006000, 0x000C0362, 0x00008000, 0x02280274,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
