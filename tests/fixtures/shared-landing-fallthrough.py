#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Two latched stretches on two paths of one function, whose second branches land behind the same plain
instruction: on one path a return, on the other a jump. The second path falls through into that
instruction, so it is also the second stretch's own landing. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000SharedLandingFallthroughTest.java prepare
declares f.

  f     1000  f(a, b, c): A0 = (a == 0), B0 = (b == 0), A2 = c ; [A2] B s2 ; NOP 5
        100e  [A0] BNOP land,0 (cycle k, lands at k+6 on land's NOP 3) ; MVK 1,A4 ; NOP 1
        1014  [A0] B B3 (k+3): latched, the return lands at k+9, as land's NOP 3 ends (SPRUFE8B 3.4)
        1018  NOP 2 ; MVK 2,A4 ; BNOP B3,5 (not taken)
  s2    1024  [B0] B land (cycle m, lands at m+6) ; MVK 3,A4 ; NOP 1
        102c  [B0] B j2 (m+3): latched, the jump lands at m+9, as land's NOP 3 ends
        1030  NOP 2 ; MVK 4,A4 (not taken: falls into land)
  land  1034  NOP 3: the first stretch's return and the second's own jump land behind it
        1036  ADD 1,A4,A4 ; BNOP B3,5
  j2    1040  ADD 2,A4,A4 ; BNOP B3,5

f(a, b, c) returns 1 when c and a are zero, 2 when c is zero and a is not, and 5 when c is not zero
(3 + 2 through j2, or 4 + 1 falling into land). The test runs f's high p-code on those paths: f's C
must mean that. An INVALID flow left at land is allowed, since a return and a jump cannot both be
typed on one instruction.

WORDS are the linked image's 32-bit words, which the toolchain stores in either byte order with the
same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  }

Source:

    ; Two latched stretches on two paths of one function: each takes a branch to land's NOP 3 and issues
    ; a second branch three cycles later, landing as that NOP 3 ends. On one path it is the return, on
    ; the other a jump to j2. Path 2 falls through into land, so land is also its own stretch's landing:
    ; one plain instruction behind which a return and a jump land.
            .global f
            .sect ".text"
    ; f(a, b, c): c picks the path; a and b whether its branches are taken.
    f:      CMPEQ   .L1     0,A4,A0         ; A0 = (a == 0)
    ||      CMPEQ   .L2     0,B4,B0         ; B0 = (b == 0)
    ||      MV      .S1     A6,A2           ; A2 = c
      [A2]  B       .S1     s2
            NOP     5
    ; Path 1: [A0] B land at cycle k lands at k+6, on land's NOP 3; the return issued at k+3 lands at
    ; k+9, as that NOP 3 ends.
      [A0]  B       .S1     land
            MVK     .S1     1,A4
            NOP     1
      [A0]  B       .S2     B3
            NOP     2
            MVK     .S1     2,A4            ; not taken: return with 2
            BNOP    .S2     B3,5
    ; Path 2: the same shape, with a jump to j2 in place of the return.
    s2:
      [B0]  B       .S1     land
            MVK     .S1     3,A4
            NOP     1
      [B0]  B       .S2     j2
            NOP     2
            MVK     .S1     4,A4            ; not taken: falls into land
    land:   NOP     3
            ADD     .L1     1,A4,A4
            BNOP    .S2     B3,5
    j2:     ADD     .L1     2,A4,A4
            BNOP    .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x02270226, 0x011806A0, 0xA0000490, 0x06AA8C6E, 0x0C6E2212, 0xC00C0362, 0x42122C6E,
    0xEB208003, 0x008CA362, 0x20000290, 0x0C6E6212, 0x20000412, 0x82122C6E, 0x26404C6E,
    0x008CA362, 0xE6800000, 0x02104058, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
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
