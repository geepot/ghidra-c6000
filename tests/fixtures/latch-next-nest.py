#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A jump into a nest of branches that is latched itself, with a second branch still in flight. Usage: IMAGE [be].

  g (1040)   a wait: the code at 1074 calls h2, reads the flag again and jumps to 1050, with [!B0] B 1074 in its last delay
             slot. That one is in flight at 1050, where h1 or h2 is called, and lands behind 1058: the wait goes round again.
  f (1000)   held: the same shape where the two nests lie close together.
  w (1100)   as g, but the wait's last branch stands right before another function, s (114c): nothing of w's lands in s.
  k (10a0)   control: the code the jump goes to issues a CALLP, which has no latched form: the warning stays.

C6000LatchNextNestTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global f, g, k, h1, h2, w, s
            .sect ".text"
    f:      CMPEQ   .L1     0,A6,A1
            CMPEQ   .L1     0,A4,A0
      [A0]  B       .S1     ft
      [!A1] BNOP    .S1     fx,3            ; lands behind the first packet at ft
            NOP
            ADD     .L1     A8,1,A8
    ft:
      [A1]  B       .S1     fy
      [!A1] BNOP    .S1     fz,3
            NOP
            ADD     .L1     A8,2,A8
    fx:     STW     .D2T1   A8,*B14[1]
            BNOP    .S2     B3,5
    fy:     STW     .D2T1   A8,*B14[2]
            BNOP    .S2     B3,5
    fz:     STW     .D2T1   A8,*B14[3]
            BNOP    .S2     B3,5
            .align  32
    g:      STW     .D2T2   B3,*B15--[2]
            LDW     .D2T2   *B14[0],B0
            NOP     4
      [!B0] B       .S1     gp
    gl:
      [B0]  B       .S1     h1
      [!B0] B       .S1     h2              ; lands behind gp's ADDKPC
            NOP     3
            ADDKPC  .S2     ge,B3,0
    ge:     MV      .L1     A4,A5
            STW     .D2T1   A5,*B14[6]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    gp:     MVK     .S1     500,A4
            ADDKPC  .S2     gr,B3,0
    gr:     BNOP    .S1     gl,4
    ||      LDW     .D2T2   *B14[0],B0
      [!B0] B       .S1     gp              ; the wait goes round again
            NOP     5
            .align  32
    k:      CMPEQ   .L1     0,A6,A1
            CMPEQ   .L1     0,A4,A0
            STW     .D2T2   B3,*B15--[2]
      [A0]  B       .S1     kt
            NOP
      [!A1] BNOP    .S1     kx,2
            NOP
            ADD     .L1     A8,1,A8
    kt:     ADD     .L1     A8,3,A8
            CALLP   .S2     h1,B3
    kx:     LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    h1:     STW     .D2T1   A4,*B14[4]
            BNOP    .S2     B3,5
    h2:     STW     .D2T1   A4,*B14[5]
            BNOP    .S2     B3,5
            .align  32
    w:      STW     .D2T2   B3,*B15--[2]
            LDW     .D2T2   *B14[0],B0
            NOP     4
      [!B0] B       .S1     wp
    wl:
      [B0]  B       .S1     h1
      [!B0] B       .S1     h2
            NOP     3
            ADDKPC  .S2     we,B3,0
    we:     MV      .L1     A4,A5
            STW     .D2T1   A5,*B14[6]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    wp:     MVK     .S1     500,A4
            ADDKPC  .S2     wr,B3,0
    wr:     BNOP    .S1     wl,4
    ||      LDW     .D2T2   *B14[0],B0
      [!B0] B       .S1     wp
    s:      BNOP    .S2     B3,4
    ||      LDW     .D1T1   *A4[0],A3
            STW     .D2T1   A3,*B14[7]
    ||      MVK     .L1     1,A4
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00980A58, 0x00100A58, 0xC0000310, 0x900A6120, 0x00000000, 0x04202058, 0x80000610, 0x900E6120,
    0x00000000, 0x04204058, 0x043822F4, 0x008CA362, 0x043842F4, 0x008CA362, 0x043862F4, 0x008CA362,
    0x01BC54F6, 0x003802E6, 0x00006000, 0x30000690, 0x20001410, 0x30001510, 0x00004000, 0x01880162,
    0x02900FD8, 0x02B8C2F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x0200FA29, 0x00000000, 0x01880162,
    0x0FF48121, 0x003802E6, 0x3FFFFE90, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00980A58, 0x00100A58, 0x01BC54F6, 0xC0000410, 0x00000000, 0x900A4120, 0x00000000, 0x04202058,
    0x04206058, 0x10000412, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
    0x023882F4, 0x008CA362, 0x0238A2F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x003802E6, 0x00006000, 0x30000690, 0x2FFFFC10, 0x3FFFFD10, 0x00004000, 0x01880162,
    0x02900FD8, 0x02B8C2F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x0200FA29, 0x00000000, 0x01880162,
    0x0FF48121, 0x003802E6, 0x3FFFFE90, 0x008C8363, 0x01900264, 0x01B8E2F5, 0x0204A358, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
