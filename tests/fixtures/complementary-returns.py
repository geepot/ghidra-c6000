#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A function that ends with one latched stretch whose two returns, on complementary predicates, both
land behind its last reachable instruction; a pad NOP follows inside the function, then the next
function. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000ComplementaryReturnsTest.java prepare
declares f and g.

  f     1000  f(a): saves B13, B13 = link, A0 = (a == 0)
        1008  [A0] BNOP t,0 (c0, lands on t at c6)
        100c  [A0] MV B13,B3 (c1)
        1010  [!A0] B h || 1014 [A0] B B3 (c2): a call and a return, both land at c8
        1018  [A0] LDW (restore, c3) ; 101c fphead ; 1020 NOP 3 (c4-c6, the BNOP lands at c6)
        1024  ADDKPC r,B3,0 (c7): h returns to r
  r     1028  MV B13,B3 ; BNOP B3,0 (d0, lands at d6) ; LDW (d1) ; NOP 2 (d2-d3)
  t     1038  NOP 2 (d4-d5, or c6-c7): one return or the other lands behind it on every way in
        103c  NOP: pad, never reached
  g     1040  the next function: calls w twice, returns
  h     1050  RETNOP B3,5 ; w 1054 RETNOP B3,5

t has no fall-through: the [A0] return lands behind it when A0 is set, r's return when it is clear, and
no other way reaches t. So f's C should not run on into the pad and g, and should make no call to w.

WORDS are the linked image's 32-bit words, which the toolchain stores in either byte order with the
same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  }

Source:

    ; A function ends with one latched stretch: a call and a return issue in one packet on complementary
    ; predicates, and both returns (that one and the call path's) land behind t. A pad NOP and the packet
    ; header follow t inside f; the next function begins at the next fetch packet.
            .global f, g
            .sect ".text"
    f:      STW     .D2T2   B13,*B15--[2]
            MV      .S2     B3,B13
            CMPEQ   .L1     0,A4,A0
            NOP     1
      [A0]  BNOP    .S1     t,0             ; c0: lands at c6, on t
      [A0]  MV      .L2     B13,B3          ; c1
      [!A0] B       .S1     h               ; c2: the call, lands at c8
    ||[A0]  B       .S2     B3              ; c2: the return, lands at c8, as t's NOP 2 ends
      [A0]  LDW     .D2T2   *++B15[2],B13   ; c3
            NOP     3                       ; c4-c6: the BNOP lands at c6
            ADDKPC  .S2     r,B3,0          ; c7: h returns to r
    r:      MV      .L2     B13,B3
            BNOP    .S2     B3,0            ; d0: lands at d6, as t's NOP 2 ends
            LDW     .D2T2   *++B15[2],B13   ; d1
            NOP     2                       ; d2-d3
    t:      NOP     2                       ; d4-d5 or c6-c7: both returns land behind it
            NOP     1                       ; pad, never reached
            .align  32
    g:      STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     w,B3
            MVK     .S1     7,A4
            CALLP   .S2     w,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    h:      RETNOP  .S2     B3,5
    w:      RETNOP  .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0xA5CF36F7, 0x0C6E0226, 0xC01C0120, 0xC1B40FDA, 0xD0000A11, 0xC00C0362, 0xC6BC52E6,
    0xE0600000, 0x00004000, 0x01820162, 0x01B40FDA, 0x008C0362, 0x06BC52E6, 0x00002000,
    0x00002000, 0x00000000, 0x015B31F7, 0x015BE212, 0x6C6E71F7, 0x008CA362, 0x008CA362,
    0x008CA362, 0x00000000, 0xE0E08000,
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
