#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A routine with its own frame, reached only by a latched branch from inside its host. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000LatchedRoutineTest.java prepare declares H
only.

  H     1000  saves A13 and B11:B10, keeps its link in B11, CALLP use; A0 = (use() == 0)
        1018  [!A0] BNOP T,4 || [A0] LDW || MV A0,A2 || CMPEQ 0,A3,A0
        1028  not taken: restores, BNOP B3,1 || LDW ; NOP 4: the return's last delay slot ends at T
  T     1032  NOP 4 ; B use ; ADDKPC back,B3,4: a call inside the stretch
  back  1040  MV A0,A2 ; [!A0] LDW
        1048  [A0] B S (cycle c) ; 104c [A2] B R (c+1), A2 a copy of A0 ; NOP 3 ; CMPEQ 0,A3,A0
        1054  [A0] B U ; [!A0] B use ; ADDKPC rp,B3,4: the not-taken path's ordinary call, which returns
              right behind its window
  rp    1064  BNOP U,5: the return point jumps over S
  S     1068  MV A13,A4 || ADDKPC S2,B3,0: runs at c+6, so B3 = S2, and R lands at c+7
              (SPRUFE8B 3.4): a call to R through a latched branch, returning to S2
  S2    1070  ADD ; U 1074 ADD ; leave 1078 restores and returns
  R     1088  its own frame (B13, B11:B10, A13:A12 pushed, link in B13), restores, returns; no
              reference but the branch at 104c, entered with B3 = S2
  use   10b0  returns

R should be a function of its own, and H's body should not hold it.

WORDS are the linked image's 32-bit words, which the toolchain stores in either byte order with the
same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  }

Source:

    ; A routine with its own frame, reached only by a latched branch from inside its host: the branch to it
    ; issues one cycle after a branch to S, so it lands as S's single packet ends, before S's ADDKPC.
            .global H, use
            .sect ".text"
    ; H: saves A13 and B11:B10, keeps its link in B11, calls use; then, if use returned 0, falls through to
    ; a return, else branches to T, which sits right after that return's last delay slot.
    H:      STW     .D2T1   A13,*B15--[2]
            STDW    .D2T2   B11:B10,*B15--[1]
            MV      .S2     B3,B11
    ||      MV      .L1     A4,A12
            CALLP   .S2     use,B3
            MV      .L1     A4,A13
    ||      LDW     .D1T1   *+A12[2],A3
            NOP     4
            CMPEQ   .L1     0,A13,A0
      [!A0] BNOP    .S2     T,4
    ||[A0]  LDW     .D1T1   *+A12[3],A3
    ||      MV      .S1     A0,A2
    ||      CMPEQ   .L1     0,A3,A0
    ; the path that leaves: restores, returns; the return's five delay slots end where T begins
            MV      .S2     B11,B3
    ||      LDDW    .D2T2   *++B15[1],B11:B10
            BNOP    .S2     B3,1
    ||      LDW     .D2T1   *++B15[2],A13
            NOP     4
    ; T: calls use, then [A0] B S issues at cycle c and [A2] B R, A2 a copy of A0, at c+1: S's packet runs at
    ; c+6 and links B3 to S2, and R lands at c+7, a call through a latched branch.
    T:      NOP     4
            B       .S2     use             ; a call inside the stretch: B3 = back, H's link stays in B11
            ADDKPC  .S2     back,B3,4
    back:   MV      .S1     A0,A2
      [!A0] LDW     .D1T1   *+A12[3],A3
      [A0]  B       .S1     S
      [A2]  B       .S2     R
            NOP     3
            CMPEQ   .L1     0,A3,A0
      [A0]  B       .S1     U               ; not reached when A0 was set: S lands first
      [!A0] B       .S2     use             ; the ordinary call, returning right behind its window
            ADDKPC  .S2     rp,B3,4
    rp:     BNOP    .S1     U,5             ; the return point jumps over S
    S:      OR      .L1     0,A13,A4        ; R's argument
    ||      ADDKPC  .S2     S2,B3,0         ; its link: R lands one cycle later and returns to S2
    S2:     ADD     .L1     2,A4,A4
    U:      ADD     .L1     A4,A13,A4
    leave:  MV      .S2     B11,B3
    ||      LDDW    .D2T2   *++B15[1],B11:B10
            BNOP    .S2     B3,1
    ||      LDW     .D2T1   *++B15[2],A13
            NOP     4
    ; R: its own frame, link kept in B13; no reference but the branch in T.
    R:      STW     .D2T2   B13,*B15--[2]
            MV      .S2     B3,B13
            STDW    .D2T2   B11:B10,*B15--[1]
            STDW    .D2T1   A13:A12,*B15--[1]
            MV      .L1     A4,A12
            ADD     .L1     1,A12,A4
            LDDW    .D2T1   *++B15[1],A13:A12
            LDDW    .D2T2   *++B15[1],B11:B10
            OR      .S2     0,B13,B3
            BNOP    .S2     B3,1
    ||      LDW     .D2T2   *++B15[2],B13
            NOP     4
    use:    RETNOP  .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x957726F7, 0x864665CF, 0xA6460B1B, 0x01B04264, 0x00006000, 0x00340A58, 0xD0198123,
    0xE0E08024, 0xC1B06265, 0x01A6404E, 0xD577658F, 0x66F721EF, 0x6C6E6C6E, 0x00001212,
    0x01888162, 0xE3C00054, 0x010006A0, 0xD1B06264, 0xC0000510, 0xA0000912, 0x01A64C6E,
    0xC0000690, 0xD0000E12, 0xE2000000, 0x01818162, 0x000AA120, 0x02340FD9, 0x01840162,
    0x02104058, 0x02348078, 0xD577658F, 0xE8001000, 0x66F721EF, 0x00006000, 0xA5CF36F7,
    0x86779577, 0x06100FD8, 0x02302058, 0xD577C677, 0xE9A00001, 0x01B406A2, 0x008C2363,
    0x06BC52E6, 0x00006000, 0x008CA362,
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
