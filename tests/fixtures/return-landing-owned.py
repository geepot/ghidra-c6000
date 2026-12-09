#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""return-landing-switch where main also calls N: N's switch must move to N. Usage: IMAGE [be].

Hand-written assembly (asm6x 8.5.0 -mv6740, .nocmp, .text linked at 0x1000), no firmware bytes.
The shape of return-landing-switch.py (see there), with main calling N as well, so N is a function.
C6000ReturnLandingTest prepare "owned" creates A before analysis, so its body runs on into N, and
stores N's table as A's. Once L ends A (SPRUFE8B 4.4.2 Figure 4-32, 3.6), A must decompile, and N,
which holds the indirect branch, must hold its switch: N's C has it. Source:

    ; An unconditional return's delay slots are a NOP 5 that another jump lands on; that jump's
    ; delay slots issue a return on its own predicate (and a call on the other), so both paths end at
    ; L. A is created before analysis, from code that runs on into N, and N's switch table is
    ; stored with A: once L ends A, N and its switch are no longer part of A, and N, which main
    ; calls, owns the switch.
            .nocmp
            .global main, A, N, f, C0, C1, TBL
            .sect ".text"
    main:   STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     A,B3
            CALLP   .S2     N,B3            ; N is a function too: main calls it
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
    N:      MVKL    .S2     TBL,B4          ; N: code nothing refers to, after A: a switch on A4
            MVKH    .S2     TBL,B4
    ||      MV      .L2X    A4,B6
            LDW     .D2T2   *+B4[B6],B5
            NOP     4
            B       .S2     B5              ; the indirect branch the stored table belongs to
            NOP     5
    C0:     MVK     .S1     10,A4
            RETNOP  .S2     B3,5
    C1:     MVK     .S1     11,A4
            RETNOP  .S2     B3,5
    f:      RETNOP  .S2     B3,5
    TBL:    .word   C0, C1"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x10000312, 0x10000992, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00901FDB,
    0x028C06A2, 0x00000000, 0x50000510, 0x40000B10, 0x41881E2A, 0x500C0362, 0x4180006A,
    0x00002000, 0x019406A2, 0x02000128, 0x000C0362, 0x00008000, 0x02083E2A, 0x0200006B,
    0x03101FDA, 0x0290CAE6, 0x00006000, 0x00140362, 0x00008000, 0x02000528, 0x008CA362,
    0x020005A8, 0x008CA362, 0x008CA362, 0x00001068, 0x00001070,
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
