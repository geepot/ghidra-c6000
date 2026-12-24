#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A latched call that lands behind a packet on no way that packet is reached. Usage: IMAGE [be].

In a nest of branches on one register, a call issued behind a jump goes only where the jump goes too: it then lands
in the code the jump went to, not behind the packet that follows in address order (SPRUFE8B 3.6, 4.2.6).

  f (1000)  [B0] BNOP tgt,3, then lab: [!B0] B e1, [B0] B e2. lab is also jumped to by [!A0] B, with [B0] BNOP tgt,2 in
            its slots. e2 goes only with a jump to tgt, so it lands there and returns to tb (1088): the packet at back
            (106c) has no call of e2.
  g (10a0)  the same with A6 moved to B0 behind the second BNOP: e2 may go where neither jump does, and then lands
            behind back2 (110c), which runs again as e2 returns there. Control: that call stays.
  k (11a0)  a loop. Its back jump at kb (1260) has [!B0] B kh in its slots, still in flight at kn, more than 64 bytes
            away, on the register kn's branches test. e2 goes only with that one, or with the one before kn, and
            returns to kb: the packet at kr (11c0) has no call of e2.
  m (1280)  ma (12a4) lies right behind a jump that always goes, so only [A0] B ma comes to it, with [!A1] BNOP mb in
            flight on the register ma's branches test. e2 lands behind mb's second packet (12b8), not at mr2 (12b0).

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked at 0x1000; checked with TI dis6x), no firmware bytes.
The shapes are ones a compiled firmware image has.

WORDS are the linked image's 32-bit words from 0x1000.
Source:

                .global f, g, h, e1, e2, k, m
                .sect ".text"
    f:          STW     .D2T2   B3,*B15--[2]
                MV      .L2     B4,B0
                CMPEQ   .L1     1,A4,A0
         [A0]   BNOP    .S1     p,5
                CMPEQ   .L1     2,A4,A0
         [!A0]  B       .S1     lab
      || [A0]   MVK     .L2     0,B0
         [A0]   B       .S1     h
         [B0]   BNOP    .S1     tgt,2
                STW     .D2T1   A4,*B14[3]
                ADDKPC  .S2     fr,B3,0
    fr:         STW     .D2T1   A4,*B14[0]
                BNOP    .S1     top,4
                MV      .L2X    A4,B0
    p:          B       .S1     h
                ADDKPC  .S2     pr,B3,3
                STW     .D2T1   A4,*B14[4]
    pr:         STW     .D2T1   A4,*B14[5]
                NOP             2
                MV      .L2X    A4,B0
                NOP             1
                STW     .D2T1   A4,*B14[6]
    top: [B0]   BNOP    .S1     tgt,3
    lab: [!B0]  B       .S1     e1
         [B0]   B       .S1     e2
                ADDKPC  .S2     back,B3,2
                MVK     .L1     3,A4
    back:       STW     .D2T1   A4,*B14[1]
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
    tgt:        ADDKPC  .S2     tb,B3,3
                MVK     .L1     4,A4
    tb:         STW     .D2T1   A4,*B14[2]
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  32
    g:          STW     .D2T2   B3,*B15--[2]
                MV      .L2     B4,B0
                CMPEQ   .L1     1,A4,A0
         [A0]   BNOP    .S1     p2,5
                CMPEQ   .L1     2,A4,A0
         [!A0]  B       .S1     lab2
      || [A0]   MVK     .L2     0,B0
         [A0]   B       .S1     h
         [B0]   BNOP    .S1     tgt2,2
                MV      .L2X    A6,B0
                ADDKPC  .S2     fr2,B3,0
    fr2:        STW     .D2T1   A4,*B14[0]
                BNOP    .S1     top2,4
                MV      .L2X    A4,B0
    p2:         B       .S1     h
                ADDKPC  .S2     pr2,B3,3
                STW     .D2T1   A4,*B14[4]
    pr2:        STW     .D2T1   A4,*B14[5]
                NOP             2
                MV      .L2X    A4,B0
                NOP             1
                STW     .D2T1   A4,*B14[6]
    top2: [B0]  BNOP    .S1     tgt2,3
    lab2: [!B0] B       .S1     e1
         [B0]   B       .S1     e2
                ADDKPC  .S2     back2,B3,2
                MVK     .L1     3,A4
    back2:      STW     .D2T1   A4,*B14[1]
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
    tgt2:       ADDKPC  .S2     tb2,B3,3
                MVK     .L1     4,A4
    tb2:        STW     .D2T1   A4,*B14[2]
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .align  32
    h:          MVK     .S1     7,A4
                B       .S2     B3
                NOP             5
                .align  32
    e1:         MVK     .S1     8,A4
                B       .S2     B3
                NOP             5
                .align  32
    e2:         MVK     .S1     9,A4
                B       .S2     B3
                NOP             5
                .align  32
    k:          STW     .D2T2   B3,*B15--[2]
                LDW     .D2T2   *B14[7],B0
                NOP             4
         [!B0]  B       .S1     kh
    kn:  [B0]   B       .S1     e1
         [!B0]  B       .S1     e2
                NOP             3
                ADDKPC  .S2     kr,B3,0
    kr:         STW     .D2T1   A4,*B14[0]
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                B       .S2     B3
                NOP             5
                .space  128
    kh:         MVK     .L1     5,A4
                ADDKPC  .S2     kb,B3,0
    kb:         BNOP    .S1     kn,4
      ||        LDW     .D2T2   *B14[7],B0
         [!B0]  B       .S1     kh
                BNOP    .S2     B3,5
                .align  32
    m:          STW     .D2T2   B3,*B15--[2]
                MV      .L1X    B4,A0
         [A0]   B       .S1     ma
      ||        CMPEQ   .L1     2,A0,A1
         [!A0]  B       .S1     e1
      || [!A0]  MVK     .L1     1,A1
         [!A1]  BNOP    .S1     mb,3
                ADDKPC  .S2     mr1,B3,0
    mr1:        BNOP    .S1     mo,5
    ma:  [A1]   B       .S1     h
         [!A1]  B       .S1     e2
                ADDKPC  .S2     mr2,B3,3
    mr2:        BNOP    .S1     mo,5
    mb:         ADDKPC  .S2     mr3,B3,3
                MVK     .L1     6,A4
    mr3:        STW     .D2T1   A4,*B14[1]
    mo:         STW     .D2T1   A4,*B14[0]
                LDW     .D2T2   *++B15[2],B3
                NOP             4
                BNOP    .S2     B3,5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00100FDA, 0x00102A58, 0xC00EA120, 0x00104A58, 0xD0000B91, 0xC000A35A, 0xC0002810,
    0x20184120, 0x023862F4, 0x01830162, 0x023802F4, 0x000E8120, 0x00101FDA, 0x00002410, 0x01896162,
    0x023882F4, 0x0238A2F4, 0x00002000, 0x00101FDA, 0x00000000, 0x0238C2F4, 0x20106120, 0x30002410,
    0x20002410, 0x01834162, 0x020CA358, 0x023822F4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000,
    0x01826162, 0x0210A358, 0x023842F4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000,
    0x01BC54F6, 0x00100FDA, 0x00102A58, 0xC00EA120, 0x00104A58, 0xD0000B91, 0xC000A35A, 0xC0001410,
    0x20184120, 0x00181FDA, 0x01830162, 0x023802F4, 0x000E8120, 0x00101FDA, 0x00001010, 0x01896162,
    0x023882F4, 0x0238A2F4, 0x00002000, 0x00101FDA, 0x00000000, 0x0238C2F4, 0x20106120, 0x30001010,
    0x20001010, 0x01834162, 0x020CA358, 0x023822F4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000,
    0x01826162, 0x0210A358, 0x023842F4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000,
    0x020003A8, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02000428, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x020004A8, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x0038E2E6, 0x00006000, 0x30001690, 0x2FFFF810, 0x3FFFFC10, 0x00004000, 0x01880162,
    0x023802F4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x0214A359, 0x00000000, 0x01880162,
    0x0FD48121, 0x0038E2E6, 0x3FFFFE90, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x00101FD8, 0xC0000491, 0x00804A58, 0xDFFFDC11, 0xD084A358, 0x900D6120, 0x01880162,
    0x0008A120, 0x8FFFD410, 0x9FFFDC10, 0x01846162, 0x0008A120, 0x01876162, 0x0218A358, 0x023822F4,
    0x023802F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
