#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A lone unconditional branch whose five delay slots cross its fetch packet's header into the next
packet, with a nested branch in the third slot. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000NativeNestedWindowTest.java prepare declares f.

  f     1000  f(a, b): copies, NOP 1 x4 (compact packet P at 1000)
        1012  BNOP x,0 (cycle c, alone in its execute packet; lands at c+6)
        1014  CMPEQ 12,A19,B0 (c+1) ; 1018 CMPLT 2,A19,A0 (c+2)
        101c  P's header word, inside the window
        1020  [!B0] B y (c+3, packet Q): nested, lands at c+9
        1024  ADD 1,A3,A3 (c+4) ; 1028 SUB A19,2,A4 (c+5)
        102c  STW ; NOP 5: after the window, reached by nothing
  x     1030  MVK 1,A4 (c+6) ; NOP 2 ; BNOP B3,5 (y lands in its place when B0 was 0)
  y     1038  ADD A4,A3,A4 ; BNOP B3,5

The window's code is reached only as the branch's delay slots, so every slot must be decoded, also
where the nest is not lifted (the test sets a user's flow override on the branch at 1012).

WORDS are the linked image's 32-bit words, which the toolchain stores in either byte order with the
same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  }

Source:

    ; A lone unconditional branch whose delay window crosses its fetch packet's header into the next
    ; packet, with a nested branch in the window's third slot.
            .global f
            .sect ".text"
    ; f(a, b): P at 1000, Q at 1020.
    f:      MV      .L1     A4,A19
            MV      .L1X    B4,A3
            MV      .L2     B4,B5
            MV      .S1     A4,A11
            ZERO    .L1     A4
            NOP     1
            NOP     1
            NOP     1
            NOP     1
            B       .S1     x               ; cycle c, lands at c+6
            CMPEQ   .L2X    12,A19,B0       ; c+1
            CMPLT   .L1     2,A19,A0        ; c+2
      [!B0] B       .S2     y               ; c+3: nested, lands at c+9
            ADD     .L1     1,A3,A3         ; c+4
            ADD     .L1     -2,A19,A4       ; c+5
            STW     .D2T2   B5,*+B15[1]
            NOP     5
    x:      MVK     .S1     1,A4            ; c+6
            NOP     2                       ; c+7, c+8: y lands at c+9 when B0 was 0
            BNOP    .S2     B3,5            ; c+9 when b0 was set
    y:      ADD     .L1     A4,A3,A4
            BNOP    .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x72466A46, 0x664EA247, 0x0C6E0626, 0x0C6E0C6E, 0x060A0C6E, 0x004D9A5A, 0x004C4AD8,
    0xE3E08000, 0x30000312, 0x018C2058, 0x024FC058, 0x8C6EBC55, 0x2C6E2212, 0x008CA362,
    0xA1EF81C0, 0xEB000000,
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
