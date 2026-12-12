#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An unconditional return whose delay slots are another jump's landing. Usage: IMAGE [be].

Hand-written assembly (asm6x 8.5.0 -mv6740, .text linked at 0x1000), no firmware bytes;
C6000ReturnLandingTest.java prepare declares main. A has two paths on B1:

  102c  [!B1] B L        ; cycle t, lands at t+6 on L
  1030  [ B1] B f        ; t+1: a call on the other path, MVKL/MVKH [B1] make R its return address
  1038  [!B1] B B3       ; t+3: a return, lands at t+9, during L's NOP 5
  1044  R: MV B5,B3 ; MVK 2,A4 ; 104c B B3   ; back from f: an unconditional return
  1050  L: NOP 5         ; that return's delay slots, and the jump's landing
  1054  N: STW B13,*SP--[2] ...         ; another function, only taken as a pointer

The return at 104c has L's NOP 5 as its delay slots, and on the jump path the return at 1038
lands during it: a branch whose delay slots finish during a multicycle NOP overrides it
(SPRUFE8B 4.4.2, Figure 4-32), and that return runs because the jump did (3.6). So L ends A on
both paths, and N is not part of A.

Assembled with .nocmp (32-bit instructions only), so the words need no reordering for big
endian. Source:

    ; An unconditional return's delay slots are a NOP 5 that another jump lands on; that jump's
    ; delay slots issue a return on its own predicate (and a call on the other), so both paths end at
    ; L and N is a function of its own.
            .nocmp
            .global main, A, N, f
            .sect ".text"
    main:   STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     A,B3
            MVK     .S1     N,A5            ; N is only taken as a pointer (a callback)
            MVKH    .S1     N,A5
            STW     .D2T1   A5,*B15[1]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            RETNOP  .S2     B3,5

    A:      MV      .L2X    A4,B1
    ||      MV      .S2     B3,B5           ; the return address, for the path that calls f
            NOP
      [!B1] B       .S1     L               ; cycle t: lands at t+6, on L
      [ B1] B       .S1     f               ; t+1: a call on the other path, returns to R
      [ B1] MVKL    .S2     R,B3            ; t+2: its return address, on its own path only
      [!B1] B       .S2     B3              ; t+3: a return, lands at t+9, during L's NOP 5
      [ B1] MVKH    .S2     R,B3            ; t+4
            NOP     2                       ; t+5, t+6: the jump lands at t+6
    R:      MV      .S2     B5,B3           ; B1 set: back from f
            MVK     .S1     2,A4
            B       .S2     B3              ; an unconditional return: its delay slots are L's NOP 5
    L:      NOP     5                       ; the delay slots of that return, and the jump's landing
    N:      STW     .D2T2   B13,*B15--[2]   ; N: a function that A does not run into
            MV      .L2     B3,B13
            ADD     .L1     A4,1,A4
            MV      .L2     B13,B3
            LDW     .D2T2   *++B15[2],B13
            RETNOP  .S2     B3,5

    f:      RETNOP  .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x10000412, 0x02882A28, 0x02800068, 0x02BC22F4, 0x01BC52E6, 0x00006000,
    0x008CA362, 0x00901FDB, 0x028C06A2, 0x00000000, 0x50000610, 0x40000990, 0x4188222A,
    0x500C0362, 0x4180006A, 0x00002000, 0x019406A2, 0x02000128, 0x000C0362, 0x00008000,
    0x06BC54F6, 0x068C0FDA, 0x02102058, 0x01B40FDA, 0x06BC52E6, 0x008CA362, 0x008CA362,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x100)
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
