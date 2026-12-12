#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch whose cases lie past another function: h's switch branch, an unpredicated B through a register
with three targets, and its cases k0-k2 behind m, a function of its own. Ghidra's Shared Return Calls
reads the switch's branch as a jump to one of its targets (the first flow reference), past the next
function m, and makes a function there; that cuts the case out of h's body. The cases are h's own code:
no function may start at one, and h's body holds each. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000SwitchCasesPastFunctionTest.java prepare
declares h and m.

  h     1000  a > 2 returns; else A3 = tbl[a] ; four delay slots ; B A3 ; NOP 5: the switch
  m     1020  returns 7: a function between the switch and its cases
  k0-k2 1028, 1030, 1038: each returns 10, 11 or 12
  tbl   1400  k0, k1, k2

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. DATA are the words of the .switch section at 0x1400; the image is zero between the two.
Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x100  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

            .global h, m
            .sect ".text"
            .nocmp
    h:      CMPLTU  .L1     2,A4,A1         ; A1: index out of range
            MVKL    .S1     tbl,A3
            MVKH    .S1     tbl,A3
      [A1]  BNOP    .S2     B3,5            ; out of range: return
            LDW     .D1T1   *+A3[A4],A3
            NOP     4                       ; the load's four delay slots
            B       .S2X    A3              ; the switch: always taken, three targets
            NOP     5
            .align  32
    m:      MVK     .S1     7,A4
            RETNOP  .S2     B3,5
    k0:     MVK     .S1     10,A4
            RETNOP  .S2     B3,5
    k1:     MVK     .S1     11,A4
            RETNOP  .S2     B3,5
    k2:     MVK     .S1     12,A4
            RETNOP  .S2     B3,5
            .sect   ".switch"
    tbl:    .word   k0, k1, k2"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00904BD8, 0x018A0028, 0x01800068, 0x808CA362, 0x018C8A64, 0x00006000, 0x000C1362,
    0x00008000, 0x020003A8, 0x008CA362, 0x02000528, 0x008CA362, 0x020005A8, 0x008CA362,
    0x02000628, 0x008CA362,
]
DATA = [
    0x00001028, 0x00001030, 0x00001038,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x400 + 4 * len(DATA))
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    for index, word in enumerate(DATA):
        struct.pack_into(endian + "I", image, 0x400 + 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
