#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""What is known on the way into a nest of latched branches. Usage: IMAGE [be].

  f (1000)   a jump to 1034 and, a cycle later, a call of h on the opposite predicate. The jump goes, so the call does not.
             1034's first packet, which issues in the call's last delay slot, copies A1 to B1, on which A2 is cleared: [A2] B
             at 1058, with [A1] B 1068 still in flight, never goes on this way.
  fk (1080)  control: the call has a predicate of its own. It may go as well, and h may change what is copied.
  g (1120)   [!B0] B 1140 is still in flight where [A0] B 1148 issues. Where the first goes, A0 has been cleared and the
             second does not go: it never lands in the code the first went to, so B1 is 0 at 1164 on every way there.
  gk (11a0)  control: A0 is cleared where the first branch does not go, so both may go.

C6000LatchKnownWayTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global f, fk, g, gk, h
            .sect ".text"
    f:      STW     .D2T2   B3,*B15--[2]
            MV      .L1X    B3,A3
            CMPEQ   .L1     0,A4,A1
            LDW     .D2T2   *B14[0],B0
            NOP     4
      [!B0] B       .S1     fs
      [B0]  B       .S1     h
            NOP     3
            ADDKPC  .S2     fr,B3,0
            NOP
    fr:     LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    fs:
      [A1]  BNOP    .S1     fx,1
    ||      MV      .L2X    A1,B1
            ADD     .L1     A8,1,A8
      [B1]  MVK     .L1     0,A2
      [A1]  B       .S1     fy
            NOP     5
            STW     .D2T1   A8,*B14[1]
            BNOP    .S2X    A3,5
    ||      ADD     .L2     8,B15,B15
    fx:
      [A2]  B       .S1     fz
            ADD     .L1     A8,3,A8
            ADD     .L1     A8,4,A8
            NOP     4
    fy:     STW     .D2T1   A8,*B14[2]
            BNOP    .S2X    A3,5
    ||      ADD     .L2     8,B15,B15
    fz:     STW     .D2T1   A8,*B14[3]
            BNOP    .S2X    A3,5
    ||      ADD     .L2     8,B15,B15
            .align  32
    fk:     STW     .D2T2   B3,*B15--[2]
            MV      .L1X    B3,A3
            CMPEQ   .L1     0,A4,A1
            LDW     .D2T2   *B14[0],B0
            LDW     .D2T2   *B14[4],B1
            NOP     4
      [!B0] B       .S1     ks
      [B1]  B       .S1     h
            NOP     3
            ADDKPC  .S2     kr,B3,0
            NOP
    kr:     LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    ks:
      [A1]  BNOP    .S1     kx,1
    ||      MV      .L2X    A1,B2
            ADD     .L1     A8,1,A8
      [B2]  MVK     .L1     0,A2
      [A1]  B       .S1     ky
            NOP     5
            STW     .D2T1   A8,*B14[1]
            BNOP    .S2X    A3,5
    ||      ADD     .L2     8,B15,B15
    kx:
      [A2]  B       .S1     kz
            ADD     .L1     A8,3,A8
            ADD     .L1     A8,4,A8
            NOP     4
    ky:     STW     .D2T1   A8,*B14[2]
            BNOP    .S2X    A3,5
    ||      ADD     .L2     8,B15,B15
    kz:     STW     .D2T1   A8,*B14[3]
            BNOP    .S2X    A3,5
    ||      ADD     .L2     8,B15,B15
            .align  32
    g:      MV      .L1     A4,A0
            MV      .L2     B4,B0
            MV      .L1     A6,A2
            MVK     .L2     0,B1
      [!B0] BNOP    .S1     go,1
      [!B0] MVK     .L1     0,A0
      [A0]  B       .S1     gn
            NOP     5
    go:     STW     .D2T1   A8,*B14[1]
            BNOP    .S2     B3,5
    gn:
      [A2]  BNOP    .S1     gp,1
            ADD     .L1     A8,1,A8
            ADD     .L1     A8,2,A8
      [A2]  B       .S1     gq
            NOP     5
            STW     .D2T1   A8,*B14[2]
            BNOP    .S2     B3,5
    gp:
      [B1]  B       .S1     gz
            ADD     .L1     A8,3,A8
            ADD     .L1     A8,4,A8
            NOP     4
    gq:     STW     .D2T1   A8,*B14[3]
            BNOP    .S2     B3,5
    gz:     STW     .D2T1   A8,*B14[4]
            BNOP    .S2     B3,5
            .align  32
    gk:     MV      .L1     A4,A0
            MV      .L2     B4,B0
            MV      .L1     A6,A2
            MVK     .L2     0,B1
      [!B0] BNOP    .S1     jo,1
      [B0]  MVK     .L1     0,A0
      [A0]  B       .S1     jn
            NOP     5
    jo:     STW     .D2T1   A8,*B14[1]
            BNOP    .S2     B3,5
    jn:
      [A2]  BNOP    .S1     jp,1
            ADD     .L1     A8,1,A8
            ADD     .L1     A8,2,A8
      [A2]  B       .S1     jq
            NOP     5
            STW     .D2T1   A8,*B14[2]
            BNOP    .S2     B3,5
    jp:
      [B1]  B       .S1     jz
            ADD     .L1     A8,3,A8
            ADD     .L1     A8,4,A8
            NOP     4
    jq:     STW     .D2T1   A8,*B14[3]
            BNOP    .S2     B3,5
    jz:     STW     .D2T1   A8,*B14[4]
            BNOP    .S2     B3,5
            .align  32
    h:      STW     .D2T1   A4,*B14[5]
            MVK     .L2     0,B1
            MVK     .L2     0,B2
            BNOP    .S2     B3,5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x018C1FD8, 0x00900A58, 0x003802E6, 0x00006000, 0x30000690, 0x20004410, 0x00004000,
    0x01820162, 0x00000000, 0x01BC52E6, 0x00006000, 0x008CA362, 0x800E2121, 0x00841FDA, 0x04202058,
    0x4100A358, 0x80000510, 0x00008000, 0x043822F4, 0x008CB363, 0x07BD005A, 0xA0000690, 0x04206058,
    0x04208058, 0x00006000, 0x043842F4, 0x008CB363, 0x07BD005A, 0x043862F4, 0x008CB363, 0x07BD005A,
    0x01BC54F6, 0x018C1FD8, 0x00900A58, 0x003802E6, 0x00B882E6, 0x00006000, 0x30000710, 0x40003410,
    0x00004000, 0x01830162, 0x00000000, 0x01BC52E6, 0x00006000, 0x008CA362, 0x800F2121, 0x01041FDA,
    0x04202058, 0x6100A358, 0x80000590, 0x00008000, 0x043822F4, 0x008CB363, 0x07BD005A, 0xA0000710,
    0x04206058, 0x04208058, 0x00006000, 0x043842F4, 0x008CB363, 0x07BD005A, 0x043862F4, 0x008CB363,
    0x07BD005A, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00100FD8, 0x00100FDA, 0x01180FD8, 0x0080A35A, 0x30082120, 0x3000A358, 0xC0000510, 0x00008000,
    0x043822F4, 0x008CA362, 0xA0092120, 0x04202058, 0x04204058, 0xA0000690, 0x00008000, 0x043842F4,
    0x008CA362, 0x40000390, 0x04206058, 0x04208058, 0x00006000, 0x043862F4, 0x008CA362, 0x043882F4,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00100FD8, 0x00100FDA, 0x01180FD8, 0x0080A35A, 0x30082120, 0x2000A358, 0xC0000510, 0x00008000,
    0x043822F4, 0x008CA362, 0xA0092120, 0x04202058, 0x04204058, 0xA0000690, 0x00008000, 0x043842F4,
    0x008CA362, 0x40000390, 0x04206058, 0x04208058, 0x00006000, 0x043862F4, 0x008CA362, 0x043882F4,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0238A2F4, 0x0080A35A, 0x0100A35A, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
