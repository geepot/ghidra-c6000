#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An LDW is masked to a word address (LDW_ALIGN) only where its base register may still hold a
constant that is no word address. Usage: IMAGE [be].

f gives A4 the constant 1, g's argument, and calls g with CALLP (SPRUFE8B CALLP p. 172: five delay
slots, B3 the return address). A4 is g's result after the call (SPRAB89B 3.2, p. 26: A4 is the first
argument and the return value; 3.4, p. 28), so the LDW through A4 at 0x100c reads a word address as
far as the decompiler knows: it must stay an ordinary load. The LDW at 0x1020 is cl6x's _args_main
shape (A3 is -1 on one path, SPRUFE8B LDW p. 299): it must stay masked, as in nested-window's ldtop.
C6000 Packet Staging marked every LDW through a register the function gives such a constant
anywhere, so the first load was masked too and decompiled as *(uint *)((int)p - ((uint)p & 3)).
The LDW at 0x1058 reads through a copy of a register that holds -1, in a return's delay slots (SPRUFE8B
4.2.6), which the walk does not step through: unmasked, the decompiler gives up on g ("Trying to construct
memory range beyond end of address space").

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. Load at 0x1000 with entry 0x1000 and
auto-analysis.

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
    f:      MV      .L2     B3,B10
            MVK     .S1     1,A4            ; g's argument, no word address
            CALLP   .S2     g,B3
            LDW     .D1T1   *+A4[1],A5      ; through g's result: a word address as far as anyone knows
            NOP             4
            MVK     .S1     -1,A3           ; cl6x's _args_main shape: A3 may still be -1 here
            CMPEQ   .L1     A5,A3,A1
      [!A1] MV      .L1     A5,A3
            LDW     .D1T1   *A3,A4
            NOP             4
            MV      .L2     B10,B3
            RETNOP  .S2     B3,5
            .align  32
    g:      ADDK    .S1     8,A4
            MVK     .S1     -1,A5
            MVK     .S2     -1,B4
            MV      .L1     A5,A3           ; A3 is -1 only by this copy
            CMPEQ   .L2X    B4,A5,B0
            B       .S2     B3
      [!B0] LDW     .D1T1   *A3,A4          ; in the return's delay slots
            NOP             4"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x050C0FDA, 0x020000A8, 0x10000812, 0x02902264, 0x00006000, 0x01FFFFA8, 0x008CAA78, 0x91940FD8,
    0x020C0264, 0x00006000, 0x01A80FDA, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02000450, 0x02FFFFA8, 0x027FFFAA, 0x01940FD8, 0x00149A7A, 0x000C0362, 0x320C0264, 0x00006000,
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
