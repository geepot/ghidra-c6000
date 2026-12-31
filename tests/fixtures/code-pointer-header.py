#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A callback's address put together across a fetch packet's header. Usage: IMAGE [be].

f passes cb (800010a0) to g: MVK writes the low half of A4, and MVKH, beside the CALLP that takes it, the high half.
The CALLP is the last instruction before its fetch packet's header (8000101c) and the MVKH the first behind it, yet
both are one execute packet: the header issues nothing (SPRUFE8B 3.5, 3.10.2). So the halves join before g can change
A4, and cb, which nothing else names, is a function.

k is f with the MVKH one packet after the CALLP: g may have changed A4 by then (SPRAB89B 3.2), so nothing names cn
(800010c0) and it is no function (control).

Ghidra's own constant tracking joins the halves in code this small; C6000CodePointerHeaderTest.java "prepare" turns it
off, so that C6000 Code Pointers does it. It also declares f, k and g.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, compressed, linked and loaded at 0x80001000; checked with TI
dis6x), no firmware bytes. The shape is one a compiled firmware image has.

WORDS are the linked image's 32-bit words. A word that holds two 16-bit slots runs the one in its low half first in
either byte order (SPRUFE8B 3.10.2.3).
Source:

                .global f, k, g
                .sect ".text"
    f:          STW     .D2T2   B3,*B15--[2]
                STW     .D2T1   A10,*B15--[2]
                MVKL    .S2     0x12345,B5
                MVKH    .S2     0x12345,B5
                STW     .D2T2   B5,*+B14[100]
                STW     .D2T2   B5,*+B14[104]
                MVKL    .S1     cb,A4
    ||          OR      .L1     0,A4,A10
                CALLP   .S2     g,B3
    ||          MVKH    .S1     cb,A4
                LDW     .D2T1   *++B15[2],A10
                LDW     .D2T2   *++B15[2],B3
                NOP             5
                B       .S2     B3
                NOP             5
                .align  32
    k:          STW     .D2T2   B3,*B15--[2]
                STW     .D2T1   A10,*B15--[2]
                MVKL    .S1     cn,A4
    ||          OR      .L1     0,A4,A10
                CALLP   .S2     g,B3
                MVKH    .S1     cn,A4
                STW     .D2T1   A4,*+B14[100]
                LDW     .D2T1   *++B15[2],A10
                LDW     .D2T2   *++B15[2],B3
                NOP             5
                B       .S2     B3
                NOP             5
                .align  32
    g:          STW     .D2T1   A4,*+B14[101]
                B       .S2     B3
                NOP             5
                .align  32
    cb:         LDW     .D2T2   *+B14[102],B4
                NOP             4
                STW     .D1T2   B4,*A4
                B       .S2     B3
                NOP             5
                .align  32
    cn:         LDW     .D2T2   *+B14[103],B4
                NOP             4
                STW     .D1T2   B4,*A4
                B       .S2     B3
                NOP             5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x257731F7, 0x0291A2AA, 0x028000EA, 0x0280647E, 0x0280687E, 0x02085029, 0x081B4646, 0xE820A000,
    0x02400068, 0x053C52E4, 0x01BC52E6, 0x00008000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000,
    0x257731F7, 0x02086029, 0x041B4646, 0x02400068, 0x0200647C, 0x71F76577, 0x01EF8C6E, 0xECA08000,
    0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0200657C, 0x8C6E01EF, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0400000,
    0x0200666E, 0x10446C6E, 0x8C6E01EF, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0C00000,
    0x0200676E, 0x00006000, 0x02100276, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
