#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A callback's address that code no function owns seems to write through. Usage: IMAGE [be].

f passes cb (80001060) to g. Behind f's return lies n (80001020), code nothing names, which stores through its own
incoming A4 (80001024). Constant tracking that runs on past a return takes f's A4 for n's, and gives that STB a write
reference to cb; C6000CodePointerStrayTest.java "prepare" makes that reference, as it depends on when the return's
landing is settled. n belongs to no function, so the reference says nothing of cb, which is a function.

m (80001080), a function, stores through a constant to w (800010a0), whose words happen to decode as code: that write is
real, and w is no function, though m passes its address on too (control).

"prepare" also decodes n and w, and declares f, g and m.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked and loaded at 0x80001000), no firmware bytes.

Source:

                .global f, g, m
                .sect ".text"
                .nocmp
    f:          STW     .D2T2   B3,*B15--[2]
                MVKL    .S1     cb,A4
                MVKH    .S1     cb,A4
                CALLP   .S2     g,B3
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
    n:          MVK     .S1     1,A3
                STB     .D1T1   A3,*A4++[1]
                B       .S2     B3
                NOP             5
                .align  32
    g:          STW     .D2T1   A4,*+B14[101]
                B       .S2     B3
                NOP             5
                .align  32
    cb:         LDW     .D2T2   *+B14[102],B4
                NOP             4
                STW     .D2T2   B4,*+B14[103]
                B       .S2     B3
                NOP             5
                .align  32
    m:          MVKL    .S1     w,A5
                MVKH    .S1     w,A5
                STW     .D1T1   A4,*A5
                MV      .L1     A5,A4
                B       .S2     B3
                NOP             5
                .align  32
    w:          LDW     .D2T2   *+B14[104],B4
                B       .S2     B3
                NOP             5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x02083028, 0x02400068, 0x10000812, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000,
    0x018000A8, 0x01903634, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0200657C, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0200666E, 0x00006000, 0x0200677E, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
    0x02885028, 0x02C00068, 0x02140274, 0x02140FD8, 0x000C0362, 0x00008000, 0x00000000, 0x00000000,
    0x0200686E, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
