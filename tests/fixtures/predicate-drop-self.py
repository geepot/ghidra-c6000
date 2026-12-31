#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An instruction that reads the register it writes keeps its predicate: f loads A0, then [!A0] MVK 0,A8,
[!A0] MVKH 0x80000000,A8 and [!A0] STW A8. Where A0 is nonzero nothing reads A8, so C6000 Predicate
Drops may drop the MVK's predicate (0x1008), but not the MVKH's (0x100c): MVKH keeps A8's low half
(SPRUFE8B MVKH), so run where A0 is nonzero it would read A8's old value there, an entry value the C
then shows as in_A8. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file
below and --unused_section_elimination=off), no firmware bytes. C6000PredicateDropTest.java declares
f with "prepare-self".

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x200 }
    SECTIONS { .text > CODE }

Source:

            .global f
            .sect ".text"
            .nocmp
    f:      LDW     .D1T1   *A4,A0
            NOP             4
      [!A0] MVK     .S1     0,A8
      [!A0] MVKH    .S1     0x80000000,A8
      [!A0] STW     .D1T1   A8,*A4[1]
            B       .S2     B3
            NOP             5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00100264, 0x00006000, 0xD4000028, 0xD4400068, 0xD4102274, 0x000C0362, 0x00008000, 0x00000000,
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
