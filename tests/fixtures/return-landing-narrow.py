#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""return-landing-body where A's flow also reaches code its body does not hold. Usage: IMAGE [be].

Hand-written assembly (asm6x 8.5.0 -mv6740, .nocmp, .text linked at 0x1000), no firmware bytes.
The shape of return-landing-body.py (see there), with two more ways out of A's entry: [!A1] B U,
to code no function owns, and [!A2] B S, to code of M, a function main calls that starts before A
and jumps over it to S. C6000ReturnLandingTest prepare "narrow" gives main, M and A the bodies their
code has, A's through N but without U and S, as an earlier analysis may leave it. Once L ends A
(SPRUFE8B 4.4.2 Figure 4-32, 3.6), N leaves A's body, and S must not join it: a refit to all A's
code reaches would take S from M (Ghidra 12.2 CreateFunctionCmd.subtractBodyFromExisting carves the
refitted range out of a function whose entry is before it). Earlier analysis decides U and what M
keeps, so the test checks neither.
Source:

    ; An unconditional return's delay slots are a NOP 5 that another jump lands on; that jump's
    ; delay slots issue a return on its own predicate (and a call on the other), so both paths end at
    ; L. A is created before analysis, from code that runs on into N: once L ends A, N is no
    ; longer part of A's body. A's flow also reaches U, which no function owns, and S, which M,
    ; a function before A, jumps over A to reach; A's body holds neither, and must not gain them
    ; when L ends A.
            .nocmp
            .global main, A, N, f, U, M, S
            .sect ".text"
    main:   STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     A,B3
            CALLP   .S2     M,B3            ; M is a function: main calls it
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            RETNOP  .S2     B3,5

    M:      STW     .D2T2   B3,*B15--[2]
            MVK     .S1     4,A4
            B       .S1     S               ; M goes on after A
            NOP     5

    A:    [!A1] B       .S1     U               ; code A reaches that its body does not hold
            NOP     5
      [!A2] B       .S1     S               ; a jump into M's code
            NOP     5
            MV      .L2X    A4,B1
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
    N:      STW     .D2T2   B13,*B15--[2]   ; N: code nothing refers to, after A
            MV      .L2     B3,B13
            ADD     .L1     A4,1,A4
            MV      .L2     B13,B3
            LDW     .D2T2   *++B15[2],B13
            RETNOP  .S2     B3,5

    f:      RETNOP  .S2     B3,5
    U:      MVK     .S1     3,A4            ; no function owns this
            RETNOP  .S2     B3,5
    S:      ADD     .L1     A4,1,A4         ; M's, after A: A's jump comes in here too
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            RETNOP  .S2     B3,5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x10000512, 0x10000312, 0x01BC52E6, 0x00006000, 0x008CA362, 0x01BC54F6,
    0x02000228, 0x00000E10, 0x00008000, 0x90000D10, 0x00008000, 0xB0000E10, 0x00008000,
    0x00901FDB, 0x028C06A2, 0x00000000, 0x50000510, 0x40000890, 0x41882E2A, 0x500C0362,
    0x4180006A, 0x00002000, 0x019406A2, 0x02000128, 0x000C0362, 0x00008000, 0x06BC54F6,
    0x068C0FDA, 0x02102058, 0x01B40FDA, 0x06BC52E6, 0x008CA362, 0x008CA362, 0x020001A8,
    0x008CA362, 0x02102058, 0x01BC52E6, 0x00006000, 0x008CA362,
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
