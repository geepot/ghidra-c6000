#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A software-pipelined call loop over a table of function pointers: its call is a register branch in
the loop branch's last delay slot, landing as the ADDKPC's NOPs end, where a first call reached with no
latched target also lands. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000LatchPcInputTest.java prepare declares f.

  f     1000  f(n, fns): saves B11, B10, A13, A11; B11 = link, B10 = fns, A11 = n, A0 = n
        1010  [!A0] B exit (a) ; [A0] LDW *B10++,B4 (a+1) ; MVK 0,A13 ; NOP 3
        1022  BNOP B4,0 (a+6): the first call, with no latched target written before it ; ADD 4,B15,A4
  loop  1028  ADDKPC ret,B3,4 (a+8): the first call lands as its NOPs end (a+12)
  ret   102c  ADD 1,A13,A13 ; CMPLTU A13,A11,A0
        1034  [A0] BNOP loop,4 || [A0] LDW *B10++,B4 || [A0] ADD 4,B15,A4 (cycle k, lands at k+6)
        1044  [A0] B B4 (k+5, the loop branch's last delay slot): latched, reading the fn loaded at k, it
              lands at k+11, as loop's ADDKPC NOPs end (SPRUFE8B 3.4)
  exit  1048  restores and returns

f's C should call through the table on every pass and read no latched branch target as an input: on
the way in from f's first call no branch target is latched, so the landing at loop reads none.

WORDS are the linked image's 32-bit words, which the toolchain stores in either byte order with the
same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  }

Source:

    ; A software-pipelined call loop over a table of function pointers: the loop's call is a register branch
    ; in the loop branch's last delay slot, landing as the ADDKPC's NOPs end, at the landing a first call also
    ; reaches with no latched target written.
            .global f
            .sect ".text"
    ; f(n, fns): calls fns[0..n-1](&local) in turn.
    f:      STW     .D2T2   B11,*B15--[2]
            STW     .D2T2   B10,*B15--[2]
            STW     .D2T1   A13,*B15--[2]
            STW     .D2T1   A11,*B15--[2]
            MV      .S2     B3,B11
    ||      MV      .L2     B4,B10
    ||      MV      .L1     A4,A11
            MV      .L1     A4,A0           ; A0 = (n != 0)
      [!A0] B       .S1     exit            ; a
      [A0]  LDW     .D2T2   *B10++[1],B4    ; a+1: fns[0]
            MVK     .S1     0,A13           ; a+2
            NOP     3                       ; a+3..a+5
            BNOP    .S2     B4,0            ; a+6: the first call, no latched target written before it
            ADD     .L1X    4,B15,A4        ; a+7: its argument, &local
    loop:   ADDKPC  .S2     ret,B3,4        ; a+8, NOPs a+9..a+12: the first call lands at a+12
    ret:    ADD     .L1     1,A13,A13
            CMPLTU  .L1     A13,A11,A0      ; k-1: i < n
      [A0]  BNOP    .S1     loop,4          ; k, lands at k+6
    ||[A0]  LDW     .D2T2   *B10++[1],B4    ; the next fn, readable at k+5
    ||[A0]  ADD     .L1X    4,B15,A4        ; the argument
      [A0]  B       .S2     B4              ; k+5, the loop branch's last delay slot: latched, lands at k+11,
                                            ; as loop's ADDKPC NOPs end (SPRUFE8B 3.4)
    exit:   MV      .S2     B11,B3
            LDW     .D2T1   *++B15[2],A11
            LDW     .D2T1   *++B15[2],A13
            LDW     .D2T2   *++B15[2],B10
            BNOP    .S2     B3,5
    ||      LDW     .D2T2   *++B15[2],B11"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x357735F7, 0x25F726F7, 0x464765CF, 0x02466646, 0xD0000910, 0xC22836E6, 0x06800028,
    0xE1E00030, 0x026F4C6E, 0x023C9058, 0x01838162, 0x06B42058, 0x002DABF8, 0xC0048121,
    0xC22836E7, 0xE0200000, 0xC23C9058, 0xC0100362, 0x65F7658F, 0x757766F7, 0x75F7A1EF,
    0x00000000, 0x00000000, 0xE3800100,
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
