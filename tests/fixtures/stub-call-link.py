#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A call through a stub that lies in the caller's own body. Usage: IMAGE [be].

  c (1000)   [!A0] B goes to a stub at 1044, which goes on to h through B31; the link 1024 is written in the branch's delay
             slots. h jumps to h2, which goes on through a pointer. By the calling convention (SPRAB89B 3.1, 3.2) h comes
             back to 1024 all the same: a call, and h1 is called behind it.
  e (1080)   control: the stub at 10c4 writes B3 on its way, so h does not come back to 10a4.

C6000StubCallLinkTest.java prepare declares the functions, each stub in its caller.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global c, e, h, h1, h2
            .sect ".text"
    c:      STW     .D2T2   B3,*B15--[2]
            CMPEQ   .L1     0,A4,A0
            MV      .L1     A0,A1
      [A0]  B       .S1     cx
      [!A0] B       .S1     cs              ; the stub
    ||[A1]  MV      .L2X    A8,B0
    ||[!A1] MVK     .S2     0,B0
      [B0]  BNOP    .S1     cy,3            ; never with the call
            ADDKPC  .S2     cr,B3,0
    cr:     STW     .D2T1   A4,*B14[1]
            CALLP   .S2     h1,B3
    cx:     STW     .D2T1   A6,*B14[3]
            MV      .L1     A6,A5
    cy:     LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            NOP
    cs:     MVKL    .S2     h,B31
            MVKH    .S2     h,B31
            B       .S2     B31
            NOP     5
            .align  64
    e:      STW     .D2T2   B3,*B15--[2]
            CMPEQ   .L1     0,A4,A0
            MV      .L1     A0,A1
      [A0]  B       .S1     ex
      [!A0] B       .S1     es              ; the stub
    ||[A1]  MV      .L2X    A8,B0
    ||[!A1] MVK     .S2     0,B0
      [B0]  BNOP    .S1     ey,3            ; never with the call
            ADDKPC  .S2     er,B3,0
    er:     STW     .D2T1   A4,*B14[1]
            CALLP   .S2     h1,B3
    ex:     STW     .D2T1   A6,*B14[3]
            MV      .L1     A6,A5
    ey:     LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            NOP
    es:     MVKL    .S2     h,B31
            MVKH    .S2     h,B31
            B       .S2     B31
            MVK     .S2     0,B3            ; the link is gone
            NOP     4
            .align  64
    h:      STW     .D2T1   A4,*B14[2]
            B       .S1     h2
            MVK     .S1     3,A4
            NOP     4
            .align  32
    h1:     STW     .D2T1   A4,*B14[5]
            BNOP    .S2     B3,5
    h2:     LDW     .D2T2   *B14[6],B4      ; goes on through a pointer: where it returns is not seen
            NOP     4
            B       .S2     B4
            NOP     5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00100A58, 0x00800FD8, 0xC0000590, 0xD0000891, 0x80201FDB, 0x9000002A, 0x200D6120,
    0x01810162, 0x023822F4, 0x10002012, 0x033862F4, 0x02980FD8, 0x01BC52E6, 0x00006000, 0x008CA362,
    0x00000000, 0x0F88802A, 0x0F80006A, 0x007C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00100A58, 0x00800FD8, 0xC0000590, 0xD0000891, 0x80201FDB, 0x9000002A, 0x200D6120,
    0x01810162, 0x023822F4, 0x10001012, 0x033862F4, 0x02980FD8, 0x01BC52E6, 0x00006000, 0x008CA362,
    0x00000000, 0x0F88802A, 0x0F80006A, 0x007C0362, 0x0180002A, 0x00006000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x023842F4, 0x00000510, 0x020001A8, 0x00006000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0238A2F4, 0x008CA362, 0x0238C2E6, 0x00006000, 0x00100362, 0x00008000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
