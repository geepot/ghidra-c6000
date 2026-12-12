#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Two functions use the same address outside memory, T = 0x02000040: a stores through it, then b
passes it in A4 to h, which takes an undefined4. a's store is a known reference; b's argument is
speculative, and Ghidra keeps a speculative reference outside memory only where a reference already
goes (SymbolicPropogator.makeReference). Ghidra's constant analysis walks a before b, so b's MVKH
gets its reference to T. A walk that sees only what was referenced when its batch began, as a and b
share one, must take b again once a has made one. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000BatchSharedTargetTest.java prepare
declares a and b void(void) and h(undefined4 x in A4).

  a  1000  MVK 0x40,A4 ; MVKH 0x2000000,A4 ; STW B4,*A4 ; return
  b  1020  MV B3,B13 ; MVK 0x40,A4 ; MVKH 0x2000000,A4 ; CALLP h ; MV B13,B3 ; return
  h  1040  return

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x100 }
    SECTIONS { .text > CODE }

Source:

            .global a, b, h
            .sect ".text"
            .nocmp
    a:      MVKL    .S1     0x02000040,A4
            MVKH    .S1     0x02000040,A4
            STW     .D1T2   B4,*A4          ; a store through T: a known reference
            RETNOP  .S2     B3,5
            .align  32
    b:      MV      .L2     B3,B13
            MVKL    .S1     0x02000040,A4
            MVKH    .S1     0x02000040,A4   ; h's undefined4 argument: speculative, T is referenced
            CALLP   .S2     h,B3
            MV      .L2     B13,B3
            RETNOP  .S2     B3,5
            .align  32
    h:      RETNOP  .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x02002028, 0x02010068, 0x02100276, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x068C0FDA, 0x02002028, 0x02010068, 0x10000412, 0x01B40FDA, 0x008CA362, 0x00000000, 0x00000000,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
