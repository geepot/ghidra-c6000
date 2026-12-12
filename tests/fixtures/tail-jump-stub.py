#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A tail-jump stub decoded after the function it jumps to has been analyzed: main calls g, so g is a
function early; s, a B to g with g's argument in the branch's delay slots, is named only by a constant
in g (MVKL/MVKH), so C6000 Code Pointers decodes it after Shared Return Calls has looked at g, and s is
no function yet when its code is added. Only Shared Return Calls' instruction trigger (Ghidra's
SharedReturnJumpAnalyzer) looks at g again then and makes s's branch a call that returns (CALL_RETURN);
once s is a function, its own branch is skipped as a thunk's. C6000 Shared Return Calls must keep that
trigger. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000TailJumpStubTest.java prepare makes main a
function; everything else comes from analysis.

  main  1000  CALLP g ; returns
  g     1020  A5 = s (MVK/MVKH) ; returns 1
  1038        a word with the reserved condition field (creg 111): no instruction, so decoding that runs on
              past g's return stops before s (cl6x warns about data in .text)
  s     1040  B g ; MVK 3,A4 in the delay slots ; NOP 4

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x100 }
    SECTIONS { .text > CODE }

Source:

            .global main, g, s
            .sect ".text"
            .nocmp
    main:   CALLP   .S2     g,B3            ; g is a function from this call on
            RETNOP  .S2     B3,5
            .align  32
    g:      MVKL    .S1     s,A5            ; g hands back s's address in A5: s is named only here
            MVKH    .S1     s,A5
            MVK     .S1     1,A4
            RETNOP  .S2     B3,5
            .word   0, 0                    ; padding (NOPs)
            .word   0E0000000h              ; creg 111, reserved (SPRUFE8B 3.6 Table 3-9): no instruction, so
                                            ; decoding does not run on into s
            .word   0
    s:      B       .S1     g               ; the tail call: g returns to s's caller
            MVK     .S1     3,A4            ; g's argument, in the branch's delay slots
            NOP     4"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x10000412, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x02882028, 0x02800068, 0x020000A8, 0x008CA362, 0x00000000, 0x00000000,
    0xE0000000, 0x00000000, 0x0FFFFC10, 0x020001A8, 0x00006000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000,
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
