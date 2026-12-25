#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A chain of three conditional calls whose delay windows overlap. Usage: IMAGE [be].

Each link of f issues [A0] B gk, sets A0 to 1 where it calls and to A10 where it does not, and then
issues [!A0] B past the next link, whose own call issues one cycle before that skip lands. No stretch
that ends with the first link's windows closes: the second link's call issues just past it with the
skip still in flight, and the second link's window holds a skip of its own, so the call cannot be
latched beside the stretch either. C6000 Nested Branch Lifting must grow the stretch over the chain
and latch every branch of it: the three calls (0x1010, 0x102c, 0x1048) and the three skips (0x1020,
0x103c, 0x1058). Natively lifted, a call's later delay slots follow the call, so whatever they read
after it is the callee's.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file below
and --unused_section_elimination=off), no firmware bytes. C6000ChainedCallsTest.java declares f, g1,
g2 and g3 with "prepare".

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x200 }
    SECTIONS { .text > CODE }

Source:
            .global f, g1, g2, g3
            .sect ".text"
            .nocmp
    f:      STW     .D2T2   B3,*B15--[2]
            STW     .D2T1   A10,*B15--[2]
            MV      .L1     A4,A0
            MV      .L1X    B4,A10
    L1:
      [ A0] B       .S1     g1
    ||      MV      .L1     A0,A1
    || [!A0] MV     .D1     A10,A0
      [ A1] MVK     .L1     1,A0
      [!A0] B       .S1     L3
            ADDKPC  .S2     r1,B3,2
    r1:     AND     .L1     A4,A10,A0
    L2:
      [ A0] B       .S1     g2
    ||      MV      .L1     A0,A1
    || [!A0] MV     .D1     A10,A0
      [ A1] MVK     .L1     1,A0
      [!A0] B       .S1     done
            ADDKPC  .S2     r2,B3,2
    r2:     AND     .L1     A4,A10,A0
    L3:
      [ A0] B       .S1     g3
    ||      MV      .L1     A0,A1
    || [!A0] MV     .D1     A10,A0
      [ A1] MVK     .L1     1,A0
      [!A0] B       .S1     done
            ADDKPC  .S2     r3,B3,2
    r3:     AND     .L1     A4,A10,A0
            NOP             1
    done:       MV      .L1     A0,A4
            LDW     .D2T1   *++B15[2],A10
            LDW     .D2T2   *++B15[2],B3
            NOP             4
            B       .S2     B3
            NOP             5
    g1:     B       .S2     B3
            ADD     .L1     1,A4,A4
            NOP             4
    g2:     B       .S2     B3
            ADD     .L1     2,A4,A4
            NOP             4
    g3:     B       .S2     B3
            ADD     .L1     3,A4,A4
            NOP             4"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x053C54F4, 0x00100FD8, 0x05101FD8, 0xC0001011, 0x00800FD9, 0xD02808F0, 0x8004A358,
    0xD0000510, 0x01824162, 0x00288F78, 0xC0000D91, 0x00800FD9, 0xD02808F0, 0x8004A358, 0xD0000910,
    0x01814162, 0x00288F78, 0xC0000B11, 0x00800FD9, 0xD02808F0, 0x8004A358, 0xD0000510, 0x01884162,
    0x00288F78, 0x00000000, 0x02000FD8, 0x053C52E4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000,
    0x000C0362, 0x02102058, 0x00006000, 0x000C0362, 0x02104058, 0x00006000, 0x000C0362, 0x02106058,
    0x00006000,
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
