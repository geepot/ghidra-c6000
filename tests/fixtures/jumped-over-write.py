#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A jump that lands past a write of a predicate two branches read. Usage: IMAGE [be].

A jump to a label has [!B0] B in its delay slots, still in flight at the label, where [B0] B h issues. In address order an
instruction between the two writes B0 again, but the jump passes over it: the two never go together.

  over (1000)   h, called at 102c, always finds the link written in its delay slots: the branches can be latched.
  arms (10c0)   the same, and a third jump issues in the call's delay slots, on a flag set to go where the call does not.
  both (1060)   control: the call reads B1 instead, so it can go with [!B0] B, which then lands before the link is written.
  mate (1140)   control: a load in the first branch's own packet writes B0 while that branch is in flight. The [!B0] branch
                tests the loaded word, not the B0 the first branch tested, so the store behind it can be reached.
  prev (1180)   control: the same with the load one packet earlier.

C6000JumpedOverWriteTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global over, both, arms, h, mate, prev
            .sect ".text"
    OVER    .macro  k, l, r, e, q, x
            STW     .D2T2   B3,*B15--[2]
            CMPEQ   .L2X    0,A8,B1
            CMPEQ   .L1     0,A4,A0
      [A0]  BNOP    .S1     k,2
      [!A0] BNOP    .S1     l,2             ; one of the two always goes
            MV      .L1     A6,A7
            CMPEQ   .L2X    0,A6,B0
      [!B0] B       .S1     e               ; in flight where the jump to l lands
    k:      MVK     .S1     9,A7
            CMPEQ   .L2X    1,A6,B0         ; not on the way to l
      [!B0] B       .S1     e
    l:
      [q]   B       .S1     h
            MVK     .S1     1,A4
            NOP     3
            ADDKPC  .S2     r,B3,0
    r:      STW     .D2T1   A4,*B14[0]
    e:      LDW     .D2T2   *++B15[2],B3
            MV      .L1     A7,A4
            NOP     3
            BNOP    .S2     B3,5
            .align  32
            .endm
    over:   OVER    ok, ol, or, oe, B0
    both:   OVER    bk, bl, br, be, B1
    arms:   STW     .D2T2   B3,*B15--[2]
            CMPEQ   .L1     0,A4,A0
      [A0]  BNOP    .S1     ak,2
      [!A0] BNOP    .S1     al,2
            MV      .L1     A6,A7
            CMPEQ   .L2X    0,A6,B0
      [!B0] B       .S1     ae
    ak:     MVK     .S1     9,A7
            CMPEQ   .L2X    1,A6,B0
      [!B0] B       .S1     ae
    al:
      [B0]  B       .S1     h
    ||[B0]  MVK     .L1     1,A0
    ||[!B0] MVK     .D1     0,A0
      [!A0] BNOP    .S1     ax,3
            ADDKPC  .S2     ar,B3,0
    ar:     STW     .D2T1   A4,*B14[0]
    ae:     LDW     .D2T2   *++B15[2],B3
            MV      .L1     A7,A4
            NOP     3
    ax:     BNOP    .S2     B3,5
            .align  32
    h:      ADD     .L1     A4,1,A4
            BNOP    .S2     B3,5
            .align  32
    mate:   CMPEQ   .L2     0,B4,B0
            NOP
      [!B0] LDW     .D2T2   *B6[0],B0
    ||[B0]    B       .S1     matea
    ||        MV      .L2     B0,B1
      [B1]  BNOP    .S1     mateb,3
            NOP
      [!B0] BNOP    .S1     matec,5          ; on the loaded word: goes or not
            STW     .D2T1   A4,*B14[2]      ; reached where it is not zero
    matea:  ADD     .L1     A4,2,A4
    mateb:  ADD     .L1     A4,3,A4
    matec:  BNOP    .S2     B3,5
            .align  32
    prev:   CMPEQ   .L2     0,B4,B0
            NOP
      [!B0] LDW     .D2T2   *B6[0],B0
      [B0]  B       .S1     preva
    ||        MV      .L2     B0,B1
      [B1]  BNOP    .S1     prevb,3
            NOP
      [!B0] BNOP    .S1     prevc,5          ; on the loaded word: goes or not
            STW     .D2T1   A4,*B14[2]      ; reached where it is not zero
    preva:  ADD     .L1     A4,2,A4
    prevb:  ADD     .L1     A4,3,A4
    prevc:  BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00A01A5A, 0x00100A58, 0xC0084120, 0xD00B4120, 0x03980FD8, 0x00181A5A, 0x30000810,
    0x038004A8, 0x00183A5A, 0x30000410, 0x20002010, 0x020000A8, 0x00004000, 0x01870162, 0x023802F4,
    0x01BC52E6, 0x021C0FD8, 0x00004000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00A01A5A, 0x00100A58, 0xC0084120, 0xD00B4120, 0x03980FD8, 0x00181A5A, 0x30000810,
    0x038004A8, 0x00183A5A, 0x30000410, 0x40001410, 0x020000A8, 0x00004000, 0x01870162, 0x023802F4,
    0x01BC52E6, 0x021C0FD8, 0x00004000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00100A58, 0xC0074120, 0xD00A4120, 0x03980FD8, 0x00181A5A, 0x30000810, 0x038004A8,
    0x00183A5A, 0x30000410, 0x20000811, 0x2004A359, 0x30000040, 0xD00B6120, 0x01870162, 0x023802F4,
    0x01BC52E6, 0x021C0FD8, 0x00004000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02102058, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00100A5A, 0x00000000, 0x301802E7, 0x20000491, 0x00800FDA, 0x400A6120, 0x00000000, 0x300BA120,
    0x023842F4, 0x02104058, 0x02106058, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00100A5A, 0x00000000, 0x301802E6, 0x20000491, 0x00800FDA, 0x400A6120, 0x00000000, 0x300BA120,
    0x023842F4, 0x02104058, 0x02106058, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
