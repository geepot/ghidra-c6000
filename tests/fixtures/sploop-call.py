#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A predicated call beside a software loop, whose link is set elsewhere. Usage: IMAGE [be].

sc (0x1000) jumps on [B0] to SC_LINK, and calls cb on [B0] four cycles later: the jump lands on the ADDKPC that sets the
link, and the call in front of SC_RET (0x1044), so where B0 != 0 cb runs and returns there. Elsewhere an SPLOOP three
cycles behind the call counts its n iterations in B4, and sc returns the count. The call's delay slots end inside the
loop's first pass (SPRUFE8B 7.14, Example 7-16). But a call's window has one way out, the callee's return: laid as the
call's window, those slots sent the path that does not call to SC_RET too, and the loop was removed as unreachable. Such
a call gets no window.

Expect: sc's C counts across passes. (The call itself is not in it: the jump's window holds another branch and an
SPLOOP, which C6000 Nested Branch Lifting refuses with a warning.) Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi
--no_compress, .text linked at 0x1000 with --unused_section_elimination=off), no firmware bytes. C6000SploopCallTest.java
declares the functions with "prepare". Source:

                .global sc, cb
                .sect ".text"
                .nocmp
    sc:         STW     .D2T2   B3,*B15--[8]
                MV      .L2X    A6,B1
                MVC     .S2     B1,ILC
                MV      .L2X    A4,B0
       [B0]     B       .S2     SC_LINK
                MVK     .L2     0,B4
                NOP     2
       [B0]     B       .S1     cb
                NOP     2
                SPLOOP  2
                NOP     1
                ADD     .L2     1,B4,B4
                NOP     1
                SPKERNEL 0,0
                NOP     5
                MV      .L1X    B4,A4
    SC_LINK:    ADDKPC  .S2     SC_RET,B3,3
    SC_RET:     LDW     .D2T2   *++B15[8],B3
                NOP     4
                B       .S2     B3
                NOP     5

    cb:         MPY     .M1     A4,A4,A4
                B       .S2     B3
                NOP     5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BD14F6, 0x00981FDA, 0x068403A2, 0x00101FDA, 0x20000812, 0x0200A35A, 0x00002000, 0x20000A90,
    0x00002000, 0x00838000, 0x00000000, 0x0210205A, 0x00000000, 0x00034000, 0x00008000, 0x02101FD8,
    0x01816162, 0x01BD12E6, 0x00006000, 0x000C0362, 0x00008000, 0x02108C80, 0x000C0362, 0x00008000,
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
