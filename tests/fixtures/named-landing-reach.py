#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A function the user named runs into code that only a latched branch's p-code reaches: its body
must hold that code. Usage: IMAGE [be].

f's B to t issues at cycle 0 and its BNOP to u in the B's fifth delay slot (SPRUFE8B 4.2.6, p. 594 and
Table 4-11: five delay slots between a branch and its target code; B p. 151, BNOP p. 165). f's B is latched: it lands
at the BNOP, whose landing goes to t. Latching the BNOP once took every flow reference off it, the
landing's to t too, so only p-code reached t; the landing's reference now stays, and is checked. A
body fixed up after the latch, from references alone, ended at f's return packet.
C6000 Unowned Code refits bodies to what they run into (C6000NestedLiftAnalyzer.fromEntry follows
p-code jumps); a function the user named kept only what its body reached by references, so t stayed
in no function, with a bookmark saying that nothing jumps there.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000NamedLandingReachTest.java prepare makes
f a function named by the user (USER_DEFINED, as a label list names one; Ghidra gives its own switch
labels that source too), with the body a fix-up after the latch leaves it (0x1000-0x1023).

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x100 }
    SECTIONS { .text > CODE }

Source:

            .global f
            .sect ".text"
            .nocmp
    f:      MV      .L1     A4,A0
    ||      MV      .L2     B4,B1
      [A0]  B       .S2     t               ; t runs after its fifth delay slot, the BNOP's packet
            NOP             3
      [A0]  MVK     .L2     0,B1            ; one of the two branches goes, never both
      [B1]  BNOP    .S1     u,2
            ADDK    .S1     4,A4
            NOP             2
            RETNOP  .S2     B3,5
            .align  32
    t:      ADDK    .S1     1,A4
            RETNOP  .S2     B3,5
            .align  32
    u:      ADDK    .S1     2,A4
            RETNOP  .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00100FD9, 0x00900FDA, 0xC0000812, 0x00004000, 0xC080A35A, 0x40184120, 0x02000250, 0x00002000,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x020000D0, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02000150, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
