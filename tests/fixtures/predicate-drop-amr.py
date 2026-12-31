#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A write that merges with circular addressing does not read its own result: f loads A0, sets B4 by
[A0] MVK 5,B4, then ADDAW B6,1,B4 writes B4 from B6 and the load reads it. ADDAW's semantics leave
part of the result unchanged where AMR selects circular addressing on B4 (SPRUFE8B 2.8.3), and the
SLEIGH writes B4 and then merges that new value with the masked address, so the p-code reads B4 after
writing it, but the instruction reads only B6 and AMR. Where A0 is zero, nothing reads the old B4, so
C6000 Predicate Drops must drop the predicate of [A0] MVK 5,B4 (0x1008). In f2, ADDAW B4,1,B4 reads
B4, so that predicate (0x1028) stays. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file
below and --unused_section_elimination=off), no firmware bytes. C6000PredicateDropTest.java declares
f and f2 with "prepare-amr".

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x200 }
    SECTIONS { .text > CODE }

Source:

            .global f, f2
            .sect ".text"
            .nocmp
    f:      LDW     .D1T1   *A4,A0
            NOP             4
      [ A0] MVK     .S2     5,B4
            ADDAW   .D2     B6,1,B4         ; writes B4 from B6: the old B4 is not read
            LDW     .D2T1   *B4,A4
            NOP             4
            B       .S2     B3
            NOP             5
            .align  32
    f2:     LDW     .D1T1   *A4,A0
            NOP             4
      [ A0] MVK     .S2     5,B4
            ADDAW   .D2     B4,1,B4         ; reads B4
            LDW     .D2T1   *B4,A4
            NOP             4
            B       .S2     B3
            NOP             5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00100264, 0x00006000, 0xC20002AA, 0x02183D42, 0x021002E4, 0x00006000, 0x000C0362, 0x00008000,
    0x00100264, 0x00006000, 0xC20002AA, 0x02103D42, 0x021002E4, 0x00006000, 0x000C0362, 0x00008000,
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
