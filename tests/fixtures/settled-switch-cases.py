#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""As unreached-call-landing, with a switch behind f's last instruction T instead of padding: code of f's
body that only T's fall-through enters. The settle pass leaves T with no fall-through and gives that
code up, the switch's dispatch with it; the switch's jump table, a word per case, still names the
cases. They are the switch's own code, not functions. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000SettledSwitchTest.java prepare declares
f, g and w.

  f     1000  as unreached-call-landing; the loop-back and the latched call at 1038 and 103a
  T     1044  NOP 3: the call's address-order landing, where the earlier conditional return lands behind
  S     1048  a > 2 returns; else A3 = tbl[a] ; four delay slots ; B A3 ; NOP 5: the dispatch, which no
              run reaches
  k0-k2 1100, 1108, 1110: each returns 10, 11 or 12, full-size words in a section of their own
  g     1080  returns ; w 1084 returns
  tbl   1400  k0, k1, k2

Any a but 0 returns without a call; f(0) calls g, w, g, w, g, w and returns. No function may start at
k0, k1 or k2.

WORDS are the linked image's 32-bit words from 0x1000, which the toolchain stores in either byte order
with the same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian.

DATA are the words of the .switch section at 0x1400; the image is zero between the two. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x100  CASES: o=0x1100 l=0x100  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .cases > CASES  .switch > SW }

Source:

    ; As unreached-call-landing, with a switch behind T instead of padding: code of f's body that only
    ; T's fall-through enters, which the settle pass gives up. Its jump table names the cases.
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
    T:      NOP     3                       ; the B g's address-order landing; only its fall-through enters S
    S:      CMPLTU  .L1     2,A4,A1         ; A1: index out of range
            MVKL    .S1     tbl,A3
            MVKH    .S1     tbl,A3
      [A1]  B       .S2     B3              ; out of range: return
      [!A1] LDW     .D1T1   *+A3[A4],A3
            ZERO    .L2     B5              ; the load's four delay slots
            ZERO    .L2     B5              ; the load's four delay slots
            ZERO    .L2     B5              ; the load's four delay slots
            ZERO    .L2     B5              ; the load's four delay slots
      [!A1] B       .S2X    A3              ; the switch
            NOP     5
            .align  32
    g:      RETNOP  .S2     B3,5
    w:      RETNOP  .S2     B3,5
            .sect   ".cases"               ; full-size words: each case on a word
            .nocmp
    k0:     BNOP    .S2     B3,4
            MVK     .S1     10,A4
    k1:     BNOP    .S2     B3,4
            MVK     .S1     11,A4
    k2:     BNOP    .S2     B3,4
            MVK     .S1     12,A4
            .sect   ".switch"
    tbl:    .word   k0, k1, k2"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x068C06A2, 0x050001A8, 0x0C6E0226, 0x2C6E08BA, 0xD00C0362, 0x00002000, 0x00001010,
    0xE1808000, 0x00006000, 0x01820162, 0x065B8506, 0x052BE058, 0x668F2506, 0x908CA362,
    0x0C0B008A, 0xEA808000, 0x4C6E0C6E, 0x00004000, 0x00904BD8, 0x018A0028, 0x01800068,
    0x800C0362, 0x918C8A64, 0xE0200000, 0x0280A35A, 0x0280A35A, 0x0280A35A, 0x0280A35A,
    0x900C1362, 0x00008000, 0x00000000, 0x00000000, 0x008CA362, 0x008CA362, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x008C8362, 0x02000528, 0x008C8362, 0x020005A8, 0x008C8362, 0x02000628,
    0x00000000, 0x00000000,
]
DATA = [
    0x00001100, 0x00001108, 0x00001110,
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
