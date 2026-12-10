#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A software-pipelined call loop over a table of function pointers: its call is a register branch
latched in the loop branch's window that lands inside the ADDKPC's NOPs. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000LatchedCallLoopTest.java prepare declares f.

  f     1000  f(n, fns): saves B11, B10, A13, A11; B11 = link, B10 = fns, A11 = n, A13 = 0, A0 = B0 = n
        1018  [A0] LDW *B10++,B5 ; [!A0] BNOP exit ; NOP 3
        1024  [B0] BNOP B5,0: the first call ; ADD 4,B15,A4
  loop  102c  ADDKPC ret,B3,4: both calls land in its NOPs
  ret   1030  LDW *B10++,B5 || ADD 1,A13,A13 ; CMPLTU A13,A11,A0 ; NOP 3
        1042  [A0] BNOP loop,0 (cycle k, lands at k+6) ; [A0] ADD 4,B15,A4 ; NOP ; [A0] B B5 at k+3, in that
              window: latched, it lands at k+9, inside loop's ADDKPC NOPs (SPRUFE8B 3.4) ; NOP 2
  exit  1052  restores and returns

f's C should call through the table on every pass, not only on the first.

WORDS are the linked image's 32-bit words, which the toolchain stores in either byte order with the
same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  }

Source:

    ; A software-pipelined call loop over a table of function pointers: the loop's call is a register branch
    ; latched in the loop branch's window, landing inside the ADDKPC's NOPs before the loop branch's own
    ; window ends.
            .global f
            .sect ".text"
    ; f(n, fns): calls fns[0..n-1](&local) in turn.
    f:      STW     .D2T2   B11,*B15--[2]
            STW     .D2T2   B10,*B15--[2]
            STW     .D2T1   A13,*B15--[2]
            STW     .D2T1   A11,*B15--[2]
            MV      .S2     B3,B11
    ||      MV      .L2     B5,B10
    ||      MV      .L1     A4,A11
            MVK     .S1     0,A13
    ||      MV      .L1     A4,A0           ; A0 = (n != 0)
    ||      MV      .L2X    A4,B0           ; and B0
      [A0]  LDW     .D2T2   *B10++[1],B5    ; fns[0]
      [!A0] B       .S1     exit
            NOP     3
      [B0]  BNOP    .S2     B5,0            ; the first call: no latched target written before it
            ADD     .L1X    4,B15,A4        ; its argument, &local
    loop:   ADDKPC  .S2     ret,B3,4        ; both calls land in these NOPs
    ret:    LDW     .D2T2   *B10++[1],B5    ; the next fn
    ||      ADD     .L1     1,A13,A13
            CMPLTU  .L1     A13,A11,A0      ; i < n
            NOP     3
      [A0]  B       .S1     loop            ; cycle k, lands at k+6
      [A0]  ADD     .L1X    4,B15,A4        ; k+1: the argument
            NOP     1
      [A0]  B       .S2     B5              ; k+3, in that window: latched, lands at k+9, after loop's ADDKPC
            NOP     2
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
    0x357735F7, 0x25F726F7, 0x46C765CF, 0x05900FD8, 0x06800029, 0x12470246, 0xC2A836E6,
    0xE4E00430, 0x4C6E067A, 0x20940362, 0x023C9058, 0x01848162, 0x02A836E7, 0x06B42058,
    0x002DABF8, 0xE0208000, 0x1DAA4C6E, 0xC23C9058, 0x00000000, 0xC0140362, 0x658F2C6E,
    0x66F765F7, 0xA1EF7577, 0xEE20A000, 0x05BC52E6,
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
