#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Callers whose 16-bit predicated branch decides whether they read a callee's A5 after the call.
Usage: IMAGE [be].

k8 leaves a table address in A5 and returns a byte in A4. A callee's result is 8 bytes (A5:A4) only where some
caller reads A5 after the call before writing it (C6000 Prototypes). In u8, [A0] BNOP u8y,5 is a 16-bit
predicated branch (Sbu8c, SPRUFE8B appendix F.4): where it is taken A0 is nonzero, so [!A0] STW A5 at u8y does
not run; where it is not taken, MVK 0,A5 writes A5 first. No path reads k8's A5, so k8 must not get an 8-byte
result. The path walk splits on the predicate of a 16-bit branch as on a 32-bit one's.

k9 is k8 again. In u9, [!A0] BNOP u9x,0 (Sbs7c) has no NOPs of its own: its five delay slots are the rows after
it, which run where it is taken, and there [!A0] STW A5 stores k9's A5. So k9 must return A5:A4.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, compressed, linked at 0x1000; checked with TI dis6x), no
firmware bytes. C6000ResultUseTest.java "prepare-compact" makes 0x1000 (k8), 0x1040 (u8), 0x1080
(k9) and 0x10c0 (u9) entry points.

WORDS are the linked image's 32-bit words from 0x1000. A word that holds two 16-bit slots runs the one in its low
half first in either byte order (SPRUFE8B 3.10.2.3).
Source:

                .global k8, u8, k9, u9
                .sect ".text"
    k8:         MVK     .S1     0x400,A5
                LDBU    .D1T1   *A5,A4
                B       .S2     B3
                NOP             5
                .align  64
    u8:         STW     .D2T2   B3,*B15--[2]
                CALLP   .S2     k8,B3
                MV      .L1     A4,A0
          [A0]  BNOP    .S1     u8y,5
                MVK     .S1     0,A5
    u8y: [!A0]  STW     .D2T1   A5,*B14[0]
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  64
    k9:         MVK     .S1     0x400,A5
                LDBU    .D1T1   *A5,A4
                B       .S2     B3
                NOP             5
                .align  64
    u9:         STW     .D2T2   B3,*B15--[2]
                CALLP   .S2     k9,B3
                MV      .L1     A4,A0
         [!A0]  BNOP    .S1     u9x,0
         [!A0]  STW     .D2T1   A5,*B14[0]
                NOP             4
    u9x:        LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x02820028, 0x01EF02CC, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0400000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0xFC1B31F7, 0xA1AA0246, 0x02800028, 0xD2B802F4, 0x6C6E71F7, 0x8C6E01EF, 0x00000000, 0xE6608000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x01EF02CC, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0400000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0xFC1B31F7, 0x01FA0246, 0xD2B802F4, 0x71F76C6E, 0x01EF6C6E, 0x00008000, 0x00000000, 0xE3608000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
