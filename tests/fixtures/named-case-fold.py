#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A function at a switch's case that the switch's own label named goes back to the switch; one the
binary's symbol table made stays. Usage: IMAGE [be].

f jumps through B4 to one of c0, c1, c2 or def, read from tab (a jump table; SPRUFE8B B p. 151: a
branch through a register). C6000 Unowned Code gives a function made at a switch's case back to the
switch's function: nothing calls it, and a branch through a register with several targets, in
another function, jumps to it. It skipped every function whose name is USER_DEFINED, as one a
person named; but Ghidra gives its own switch labels that source (JumpTable.writeOverride, in
SoftwareModeling's ghidra/program/model/pcode/JumpTable.java), and a case function takes the case's
label as its name, so such cases stayed functions. C6000NamedCaseFoldTest.java prepare makes c1 a
function named case_1 (USER_DEFINED, as that label) and c2 a function named c2 by the binary's
symbol table (IMPORTED), which stays one. It also makes c0 a function with a name a person gave
(handler, USER_DEFINED): that one stays too, as only Ghidra's own case label gives its function up.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. Load at 0x1000.

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets; tab holds addresses),
the same values in either byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x100 }
    SECTIONS { .text > CODE }

Source:

            .global f
            .sect ".text"
            .nocmp
    f:      MVKL    .S2     tab,B5
            MVKH    .S2     tab,B5
            CMPLTU  .L2     2,B4,B0
      [ B0] B       .S1     def
      [!B0] LDW     .D2T2   *+B5[B4],B4
            NOP             4
            B       .S2     B4
            NOP             5
    c0:     ADDK    .S1     0x30,A4
            B       .S2     B3
            NOP             5
    c1:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
    c2:     ADDK    .S1     0x20,A4
            B       .S2     B3
            NOP             5
    def:    ADDK    .S1     9,A4
            B       .S2     B3
            NOP             5
    tab:    .word   c0
            .word   c1
            .word   c2
            .word   def"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x0288282A, 0x0280006A, 0x00104BDA, 0x20000890, 0x32148AE6, 0x00006000, 0x00100362, 0x00008000,
    0x02001850, 0x000C0362, 0x00008000, 0x02000850, 0x000C0362, 0x00008000, 0x02001050, 0x000C0362,
    0x00008000, 0x020004D0, 0x000C0362, 0x00008000, 0x00001020, 0x0000102C, 0x00001038, 0x00001044,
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
