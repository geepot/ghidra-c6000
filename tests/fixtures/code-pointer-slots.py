#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A handler's address put together around a jump. Usage: IMAGE [be].

f stores cb (80001080) in a word: MVK, beside BNOP fx,0, writes the low half of B4, and MVKH, in the jump's delay slots,
the high half. The slots run whatever the jump does (SPRUFE8B 4.2.6), so the halves join, and cb, which nothing else
names, is a function. Ghidra lists the registers a branch's delay slots write as the branch's own results; taken for a
write of B4, the jump lost the low half.

k is f with another write of B4 between the halves, in a delay slot too: cn (800010a0) is not named and is no function
(control).

C6000CodePointerHeaderTest.java "prepare slots" declares f and k and turns Ghidra's constant tracking off, so that C6000
Code Pointers joins the halves.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked and loaded at 0x80001000), no firmware bytes.
The shape is one a compiled firmware image has.

Source:

                .global f, k
                .sect ".text"
                .nocmp
    f:          MVK     .S2     cb,B4
    ||          BNOP    .S1     fx,0
                ADD     .L1     A4,1,A4
                MVKH    .S2     cb,B4
                STW     .D2T2   B4,*+B14[100]
                NOP             2
                STW     .D2T1   A4,*+B14[101]
    fx:         B       .S2     B3
                NOP             5
                .align  64
    k:          MVK     .S2     cn,B4
    ||          BNOP    .S1     kx,0
                LDW     .D2T1   *+B14[102],A5
                MVK     .S2     7,B4
                MVKH    .S2     cn,B4
                STW     .D2T2   B4,*+B14[100]
                NOP             1
                STW     .D2T1   A5,*+B14[101]
    kx:         B       .S2     B3
                NOP             5
                .align  64
    cb:         LDW     .D2T2   *+B14[103],B4
                NOP             4
                STW     .D2T2   B4,*+B14[104]
                B       .S2     B3
                NOP             5
                .align  32
    cn:         LDW     .D2T2   *+B14[105],B4
                NOP             4
                STW     .D2T2   B4,*+B14[106]
                B       .S2     B3
                NOP             5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x0208402B, 0x00070120, 0x02102058, 0x0240006A, 0x0200647E, 0x00002000, 0x0200657C, 0x000C0362,
    0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0208502B, 0x00080120, 0x0280666C, 0x020003AA, 0x0240006A, 0x0200647E, 0x00000000, 0x0280657C,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0200676E, 0x00006000, 0x0200687E, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
    0x0200696E, 0x00006000, 0x02006A7E, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
