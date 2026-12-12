#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A function's loop ends with an unconditional loop-back and, one packet later, a latched call; the
loop-back always lands first, so the call's address-order landing, on the function's last instruction
T, is reached by no run. An earlier stretch's conditional return lands behind T too. Compact fetch
packets. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000UnreachedCallLandingTest.java prepare
declares f, g and w.

  f     1000  f(a): B13 = link ; A10 = 3 ; A0 = (a == 0)
        100c  [!A0] B T (c0, lands on T at c6) ; 1010 [!A0] B B3 (c3, lands behind T's NOP 3): a != 0 returns
        1016  B g (c6): the first call, lands behind L
  L     1020  ADDKPC ret,B3,0: both calls to g land behind it
  ret   1024  w(A10) by CALLP ; A10 -= 1 ; B3 = B13 ; [!A1] return when A10 is 0
        1034  B L (d0, lands behind 103a's NOP 3) ; 1036 B g (d1, lands behind L's ADDKPC)
  T     1040  NOP 3: f's last instruction; seven pad NOPs follow
  g     1060  returns ; w 1064 returns

Any a but 0 returns without a call; f(0) calls g, w, g, w, g, w and returns. The call's landing at T
is never passed: no flow at T may be left INVALID by it, and f's C must have no unreachable block.

WORDS are the linked image's 32-bit words from 0x1000, which the toolchain stores in either byte order
with the same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A loop's latched call has an address-order landing that no run reaches: the unconditional loop-back
    ; always lands first. That landing is on T, where a conditional return of an earlier stretch lands too.
            .global f, g, w
            .sect ".text"
    f:      MV      .S2     B3,B13
            MVK     .S1     3,A10
            CMPEQ   .L1     0,A4,A0         ; A0 = (a == 0)
            NOP     1
      [!A0] B       .S1     T               ; c0: lands at c6, on T
            NOP     2                       ; c1-c2
      [!A0] B       .S2     B3              ; c3: lands at c9, behind T's NOP 3
            NOP     2                       ; c4-c5
            B       .S1     g               ; c6: the first call, lands at c12, behind L
            NOP     4                       ; c7-c10
    L:      ADDKPC  .S2     ret,B3,0        ; c11: both calls to g land behind this
    ret:    MV      .L1     A10,A4
            CALLP   .S2     w,B3
            SUB     .L1     A10,1,A10
            MV      .L1     A10,A1
            MV      .S2     B13,B3
      [!A1] BNOP    .S2     B3,5            ; the loop's exit: a conditional return
            B       .S1     L               ; d0: the loop-back, lands at d6
            B       .S2     g               ; d1: latched call, lands at d7, behind L's ADDKPC
            NOP     1                       ; d2
            NOP     3                       ; d3-d5: the B L lands behind this
    T:      NOP     3                       ; f's last instruction: the B g's address-order landing
            .align  32
    g:      RETNOP  .S2     B3,5
    w:      RETNOP  .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x068C06A2, 0x050001A8, 0x0C6E0226, 0x2C6E083A, 0xD00C0362, 0x0C0A2C6E, 0x00006000,
    0xE5808000, 0x01810162, 0x045B8506, 0x052BE058, 0x668F2506, 0x908CA362, 0x080B000A,
    0x4C6E0C6E, 0xED408000, 0x00004000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x008CA362, 0x008CA362, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000,
]
DATA = [

]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x400 + 4 * len(DATA) if DATA else 4 * len(WORDS))
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    for index, word in enumerate(DATA):
        struct.pack_into(endian + "I", image, 0x400 + 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
