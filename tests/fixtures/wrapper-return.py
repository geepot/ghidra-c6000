#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prototypes from call sites whose argument and result move inside one execute packet, and a 64-bit
argument a function stores whole at entry. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file
below), no firmware bytes. C6000WrapperReturnTest.java prepare declares the thirty-two functions.

  get    1000  returns 5 in A4
  put    1020  put(p, v): *p = v (A4, B4)
  wrap   1040  CALLP get || LDW *A3,A4: loads get's (unused) argument, returns get's A4
  leave  1060  CALLP put || LDW *A3,A4 || MV A4,B4: the MV reads A4 in the packet that loads it, so
               it reads leave's own argument (SPRUFE8B 3.4: a result can be read one cycle after its
               operands at the earliest, a load's four); leave(x) is put(*q, x)
  user1-3 1080, 10a0, 10c0: CALLP wrap ; CALLP leave: leave(wrap()), wrap's A4 handed on unchanged
  hi     10e0  STDW A5:A4 to the stack, LDDW it back, returns the sum of the halves: one 64-bit argument
  hiuser 1100  sets A4 and A5, calls hi
  f      1120  returns 2 in A4, 3 left in A5 (scratch)
  chk    1140  [!A0] LDW *A3,A5 || [A0] B cdone, then [!A0] LDW *A5,A4 in the branch's last delay slot (the
               loaded A5): a write of A5 first, no read of the caller's (the branch's p-code lists A5 among
               its inputs for the delay slot's load, which is no read of the branch's)
  fuser1-3 1160, 1180, 11a0: CALLP f ; CALLP chk: chk does not read A5, so no caller uses f's A5
  g2     11c0  returns 9 in A4
  ruser  11e0  (two fetch packets) CALLP g2 ; BNOP rl,2 ; MV A4,B0 in the branch's delay slot: the slot runs, so it reads g2's A4
  hn     1220  BNOP B3,1, then ADD A4,1,A4 and ADD A5,1,A5 in its delay slots: reads A5:A4 (the return branch's
               result objects list the slots' writes, which are no write of the branch's)
  hnuser 1240  (two fetch packets) sets A4 and A5, calls hn
  g3     1280  returns 7 in A4
  rret   12a0  CALLP g3 ; ... ; BNOP B3,0, then AND A4,A3,A4 in its return's delay slots: reads g3's A4
  g4     12c0  returns 8 in A4
  sarg   12e0  CALLP g4 ; B leave with ADDKPC and MVK 1,A4 in its delay slots: leave reads A4, but the slot
               wrote it before leave starts, so g4's A4 is not used
  g5     1300  returns 4 in A4
  parg   1320  CALLP g5 ; MVK 11,A4 || CALLP leave: leave reads A4, but a call starts after its whole execute
               packet, so it reads the MVK's 11, not g5's A4
  g6     1340  returns 6 in A4
  parg2  1360  CALLP g6 ; ADD || CALLP leave || MVK 11,A4: as parg, with the write after the call in its packet
  g8     1380  returns 8 in A4
  larg   13a0  (two fetch packets) CALLP g8 ; B leave with LDW *A3,A4 in its first delay slot, NOP 3 and
               ADDKPC: the load lands as leave starts (four delay slots, SPRUFE8B 4.2), so leave reads the
               loaded A4, not g8's
  g9     13e0  returns 9 in A4
  larg2  1400  (two fetch packets) CALLP g9 ; B l2x || MVK, then B leave in its window (cycle 1), LDW *A3,A4
               (cycle 2), NOP 3: the first branch lands on l2x's ADDKPC (cycle 6), leave starts in cycle 7, when the
               load lands (four delay slots, SPRUFE8B 4.2), so leave reads the loaded A4, not g9's (a branch in
               another's window: the latched lifting, the call at its landing)
  g10    1440  returns 10 in A4
  larg3  1460  (two fetch packets) [B1] B l3o ; [A0] B g10 || four more ; MV A4,A6 ; [!A0] BNOP l3o,2 ;
               ADDKPC l3r ; l3r: MVK 1,A4: the call issues in the jump's window and, both taken, the jump leaves with
               the call still to land, so the lifting keeps the nested-window warning (not latched); the call's
               native window holds no other branch, so it ends before the BNOP and the listing's call returns into
               the hardware window. The hardware returns to l3r, which overwrites A4; the MV reads the caller's A4

wrap must return A4 (all its callers hand it to leave, which reads it), leave must take A4, and hi's
argument must be the pair A5:A4, f returns 4 bytes in A4, not 8 in A5:A4, g2
returns A4, hn takes A5:A4, g3 returns A4, and g4, g5, g6, g8, g9 and g10 get no return
from sarg, parg, parg2, larg, larg2 and larg3.

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x800 }
    SECTIONS { .text > CODE }

Source:

            .global get, put, wrap, leave, user1, user2, user3, hi, hiuser, f, chk, fuser1, fuser2, fuser3, g2, ruser, hn, hnuser, g3, rret, g4, sarg, g5, parg, g6, parg2, g8, larg, g9, larg2, g10, larg3
            .sect ".text"
    get:    MVK     .S1     5,A4
            BNOP    .S2     B3,5
            .align  32
    put:    STW     .D1T2   B4,*A4
            BNOP    .S2     B3,5
            .align  32
    wrap:   STW     .D2T2   B3,*B15--[2]
            MVK     .S1     0x400,A3
            CALLP   .S2     get,B3
    ||      LDW     .D1T1   *A3,A4
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    leave:  STW     .D2T2   B3,*B15--[2]
            MVK     .S1     0x400,A3
            CALLP   .S2     put,B3
    ||      LDW     .D1T1   *A3,A4
    ||      MV      .L2X    A4,B4
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    user1:  STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     wrap,B3
            CALLP   .S2     leave,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    user2:  STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     wrap,B3
            CALLP   .S2     leave,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    user3:  STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     wrap,B3
            CALLP   .S2     leave,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    hi:     ADDK    .S2     -16,B15
            STDW    .D2T1   A5:A4,*+B15[1]
            LDDW    .D2T2   *+B15[1],B5:B4
            NOP     4
            ADD     .L2     B5,B4,B0
            MV      .L1X    B0,A4
            ADDK    .S2     16,B15
            BNOP    .S2     B3,5
            .align  32
    hiuser: STW     .D2T2   B3,*B15--[2]
            MVK     .S1     1,A4
            MVK     .S1     2,A5
            CALLP   .S2     hi,B3
            STW     .D2T1   A4,*B14[0]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    f:      MVK     .S1     3,A5
            MVK     .S1     2,A4
            BNOP    .S2     B3,5
            .align  32
    chk:    MVK     .S1     0x400,A3
            CMPEQ   .L1     A4,0,A0
      [!A0] LDW     .D1T1   *A3,A5
    ||[A0]  B       .S1     cdone
            NOP     4
      [!A0] LDW     .D1T1   *A5,A4
    cdone:  BNOP    .S2     B3,5
            .align  32
    fuser1: STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     f,B3
            CALLP   .S2     chk,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    fuser2: STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     f,B3
            CALLP   .S2     chk,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    fuser3: STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     f,B3
            CALLP   .S2     chk,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    g2:     MVK     .S1     9,A4
            BNOP    .S2     B3,5
            .align  32
    ruser:  STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     g2,B3
            BNOP    .S1     rl,2
            MV      .L2X    A4,B0
            NOP     2
    rl:     [B0]    STW     .D2T2   B0,*B14[0]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    hn:     BNOP    .S2     B3,1
            ADD     .L1     A4,1,A4
            ADD     .L1     A5,1,A5
            NOP     2
            .align  32
    hnuser: STW     .D2T2   B3,*B15--[2]
            MVK     .S1     1,A4
            MVK     .S1     2,A5
            CALLP   .S2     hn,B3
            STW     .D2T1   A4,*B14[0]
            STW     .D2T1   A5,*B14[1]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    g3:     MVK     .S1     7,A4
            BNOP    .S2     B3,5
            .align  32
    rret:   STW     .D2T2   B3,*B15--[2]
            MVK     .S1     1,A3
            CALLP   .S2     g3,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,0
            AND     .L1     A4,A3,A4
            NOP     4
            .align  32
    g4:     MVK     .S1     8,A4
            BNOP    .S2     B3,5
            .align  32
    sarg:   STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     g4,B3
            B       .S1     leave
            ADDKPC  .S2     sret,B3,3
            MVK     .S1     1,A4
    sret:   LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    g5:     MVK     .S1     4,A4
            BNOP    .S2     B3,5
            .align  32
    parg:   STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     g5,B3
            MVK     .S1     11,A4
    ||      CALLP   .S2     leave,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    g6:     MVK     .S1     6,A4
            BNOP    .S2     B3,5
            .align  32
    parg2:  STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     g6,B3
            ADD     .L2     1,B4,B4
    ||      CALLP   .S2     leave,B3
    ||      MVK     .S1     11,A4
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    g8:     MVK     .S1     8,A4
            BNOP    .S2     B3,5
            .align  32
    larg:   STW     .D2T2   B3,*B15--[2]
            MVK     .S1     0x400,A3
            CALLP   .S2     g8,B3
            B       .S1     leave
            LDW     .D1T1   *A3,A4
            NOP     3
            ADDKPC  .S2     lret,B3,0
    lret:   LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    g9:     MVK     .S1     9,A4
            BNOP    .S2     B3,5
            .align  32
    larg2:  STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     g9,B3
            B       .S2     l2x
    ||      MVK     .S1     0x400,A3
            B       .S1     leave
            LDW     .D1T1   *A3,A4
            NOP     3
            ADDKPC  .S2     l2b,B3,0
    l2x:    ADDKPC  .S2     l2b,B3,0
    l2b:    LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    g10:    MVK     .S1     10,A4
            BNOP    .S2     B3,5
            .align  32
    larg3:  STW     .D2T2   B3,*B15--[2]
            LDW     .D2T1   *B14[2],A0
            LDW     .D2T2   *B14[3],B1
            NOP     4
      [B1]  B       .S2     l3o
      [A0]  B       .S1     g10
    ||      MV      .L2X    A4,B4
    ||      ADD     .L1     1,A3,A3
    ||      ADD     .D1     1,A5,A5
    ||      ADD     .S2     1,B5,B5
            MV      .L1     A4,A6
      [!A0] BNOP    .S2     l3o,2
            ADDKPC  .S2     l3r,B3,0
    l3r:    MVK     .S1     1,A4
            STW     .D2T1   A4,*B14[1]
    l3o:    LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x020002A8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02100276, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x01820028, 0x1FFFF813, 0x020C0264, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000,
    0x01BC54F6, 0x01820028, 0x1FFFF813, 0x020C0265, 0x02101FDA, 0x01BC52E6, 0x00006000, 0x008CA362,
    0x01BC54F6, 0x1FFFF812, 0x1FFFFC12, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFF412, 0x1FFFF812, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFF012, 0x1FFFF412, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000,
    0x07FFF852, 0x023C23C4, 0x023C23E6, 0x00006000, 0x0010A07A, 0x02001FD8, 0x07800852, 0x008CA362,
    0x01BC54F6, 0x020000A8, 0x02800128, 0x1FFFFC12, 0x023802F4, 0x01BC52E6, 0x00006000, 0x008CA362,
    0x028001A8, 0x02000128, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01820028, 0x00100A58, 0xD28C0265, 0xC0000310, 0x00006000, 0xD2140264, 0x008CA362, 0x00000000,
    0x01BC54F6, 0x1FFFF812, 0x1FFFFC12, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFF412, 0x1FFFF812, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFF012, 0x1FFFF412, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000,
    0x020004A8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFFC12, 0x00054120, 0x00101FDA, 0x00002000, 0x203802F6, 0x01BC52E6, 0x00006000,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x008C2362, 0x02102058, 0x02942058, 0x00002000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x020000A8, 0x02800128, 0x1FFFFC12, 0x023802F4, 0x02B822F4, 0x01BC52E6, 0x00006000,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x020003A8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x018000A8, 0x1FFFFC12, 0x01BC52E6, 0x00006000, 0x008C0362, 0x020C8F78, 0x00006000,
    0x02000428, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFFC12, 0x0FFFB010, 0x01856162, 0x020000A8, 0x01BC52E6, 0x00006000, 0x008CA362,
    0x02000228, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFFC12, 0x020005A9, 0x1FFFA812, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000,
    0x02000328, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFFC12, 0x0210205B, 0x1FFFA013, 0x020005A8, 0x01BC52E6, 0x00006000, 0x008CA362,
    0x02000428, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x01820028, 0x1FFFFC12, 0x0FFF9810, 0x020C0264, 0x00004000, 0x01870162, 0x01BC52E6,
    0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x020004A8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFFC12, 0x00000413, 0x01820028, 0x0FFF8C10, 0x020C0264, 0x00004000, 0x01890162,
    0x01810162, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02000528, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x003842E4, 0x00B862E6, 0x00006000, 0x40000792, 0xCFFFFC11, 0x02101FDB, 0x018C2059,
    0x02942941, 0x029421A2, 0x03100FD8, 0xD0074122, 0x01850162, 0x020000A8, 0x023822F4, 0x01BC52E6,
    0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
