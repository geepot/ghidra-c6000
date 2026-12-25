#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch whose guard compares with a limit in a register that was set before a tree of compares. Usage: IMAGE [be].

  far (1000)    B4 is 3, then [A0] B fart goes over a return into the tree, which is longer than a look-back decodes.
                [A0] B farm, latched with the [A1] B leave behind it, lands past a fetch packet's header, at a label
                just before the guard [!A1] CMPLTU B4,A3,B0 || [A1] MVK 1,B0. So B4 is 3 on every way to it.
  other (1124)  control: the jump to the inner label brings 5 there, so no one limit bounds the switch.

C6000SwitchFarLimitTest.java prepare declares both. The table (k0 to k3) is at 1400; behind it lie three pointers of another.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, compact code; linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000 and DATA those at 0x1400; the image is zero between the two.
Source:

            .global far, other, k0, k1, k2, k3
    tbl:    .set    1400h                   ; k0 to k3, which the fixture puts there: .word in .text stops compression
            .sect ".text"
    far:    MVK     .S2     3,B4            ; the limit
    ||      MV      .S1     A4,A3
    ||      CMPEQ   .L1     0,A6,A0
      [A0]  B       .S1     fart
            NOP     5
            BNOP    .S2     B3,4            ; nothing falls into the tree
            MVK     .S1     55,A4
    fart:   ADD     .D1     A7,4,A7
            ADD     .D1     A8,1,A8
            ADD     .D1     A8,2,A8
            ADD     .D1     A8,3,A8
            ADD     .D1     A8,4,A8
            ADD     .D1     A8,5,A8
            ADD     .D1     A8,6,A8
            ADD     .D1     A8,7,A8
            ADD     .D1     A8,8,A8
            ADD     .D1     A8,9,A8
            ADD     .D1     A8,10,A8
            ADD     .D1     A8,11,A8
            ADD     .D1     A8,12,A8
            ADD     .D1     A8,13,A8
            ADD     .D1     A8,14,A8
            ADD     .D1     A8,15,A8
            ADD     .D1     A8,1,A8
            ADD     .D1     A8,2,A8
            ADD     .D1     A8,3,A8
            ADD     .D1     A8,4,A8
            ADD     .D1     A8,5,A8
            ADD     .D1     A8,6,A8
            ADD     .D1     A8,7,A8
            ADD     .D1     A8,8,A8
            ADD     .D1     A8,9,A8
            ADD     .D1     A8,10,A8
            ADD     .D1     A8,11,A8
            ADD     .D1     A8,12,A8
            ADD     .D1     A8,13,A8
            ADD     .D1     A8,14,A8
            ADD     .D1     A8,15,A8
            ADD     .D1     A8,1,A8
            ADD     .D1     A8,2,A8
            ADD     .D1     A8,3,A8
            ADD     .D1     A8,4,A8
            ADD     .D1     A8,5,A8
            ADD     .D1     A8,6,A8
            ADD     .D1     A8,7,A8
            ADD     .D1     A8,8,A8
            ADD     .D1     A8,9,A8
            ADD     .D1     A8,10,A8
            .align  32
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            CMPEQ   .L1     9,A3,A0
            CMPEQ   .L1     8,A3,A1
      [A0]  B       .S1     farm           ; lands with the next one in flight
      [A1]  B       .S1     leave
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     1,A6
            MVK     .S1     2,A7
    farm:   CMPEQ   .L1     7,A3,A1
      [A1]  B       .S1     leave
      [!A1] CMPLTU  .L2X    B4,A3,B0        ; past 3, or out already
    ||[A1]  MVK     .S2     1,B0
            ADD     .D1     A7,3,A7
      [!B0] BNOP    .S1     fard,1
            MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            SHL     .S1     A3,2,A3
            ADD     .L1X    A3,B5,A3
            BNOP    .S2     B3,4
            MVK     .S1     99,A4
    fard:   LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    other:  MVK     .S2     3,B4            ; the limit
    ||      MV      .S1     A4,A3
    ||      CMPEQ   .L1     0,A6,A0
      [A0]  B       .S1     othert
            NOP     5
            BNOP    .S2     B3,4            ; nothing falls into the tree
            MVK     .S1     55,A4
    othert: ADD     .D1     A7,4,A7
            ADD     .D1     A8,1,A8
            ADD     .D1     A8,2,A8
            ADD     .D1     A8,3,A8
            ADD     .D1     A8,4,A8
            ADD     .D1     A8,5,A8
            ADD     .D1     A8,6,A8
            ADD     .D1     A8,7,A8
            ADD     .D1     A8,8,A8
            ADD     .D1     A8,9,A8
            ADD     .D1     A8,10,A8
            ADD     .D1     A8,11,A8
            ADD     .D1     A8,12,A8
            ADD     .D1     A8,13,A8
            ADD     .D1     A8,14,A8
            ADD     .D1     A8,15,A8
            ADD     .D1     A8,1,A8
            ADD     .D1     A8,2,A8
            ADD     .D1     A8,3,A8
            ADD     .D1     A8,4,A8
            ADD     .D1     A8,5,A8
            ADD     .D1     A8,6,A8
            ADD     .D1     A8,7,A8
            ADD     .D1     A8,8,A8
            ADD     .D1     A8,9,A8
            ADD     .D1     A8,10,A8
            ADD     .D1     A8,11,A8
            ADD     .D1     A8,12,A8
            ADD     .D1     A8,13,A8
            ADD     .D1     A8,14,A8
            ADD     .D1     A8,15,A8
            ADD     .D1     A8,1,A8
            ADD     .D1     A8,2,A8
            ADD     .D1     A8,3,A8
            ADD     .D1     A8,4,A8
            ADD     .D1     A8,5,A8
            ADD     .D1     A8,6,A8
            ADD     .D1     A8,7,A8
            ADD     .D1     A8,8,A8
            ADD     .D1     A8,9,A8
            ADD     .D1     A8,10,A8
            .align  32
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            CMPEQ   .L1     9,A3,A0
            CMPEQ   .L1     8,A3,A1
      [A0]  B       .S1     otherm           ; lands with the next one in flight
      [A1]  B       .S1     leave
      [A0]  MVK     .S2     5,B4
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     1,A6
            MVK     .S1     2,A7
    otherm: CMPEQ   .L1     7,A3,A1
      [A1]  B       .S1     leave
      [!A1] CMPLTU  .L2X    B4,A3,B0        ; past 3, or out already
    ||[A1]  MVK     .S2     1,B0
            ADD     .D1     A7,3,A7
      [!B0] BNOP    .S1     otherd,1
            MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            SHL     .S1     A3,2,A3
            ADD     .L1X    A3,B5,A3
            BNOP    .S2     B3,4
            MVK     .S1     99,A4
    otherd: LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
    k0:     BNOP    .S2     B3,4
            MVK     .S1     10,A4
    k1:     BNOP    .S2     B3,4
            MVK     .S1     11,A4
    k2:     BNOP    .S2     B3,4
            MVK     .S1     12,A4
    k3:     BNOP    .S2     B3,4
            MVK     .S1     13,A4
    leave:  BNOP    .S2     B3,4
            MVK     .S1     77,A4
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x624E6213, 0x022A0326, 0x81EF8C6E, 0x02001BA8, 0x039C8940, 0x04202940, 0x04204940, 0xE0E08003,
    0x04206940, 0x04208940, 0x0420A940, 0x0420C940, 0x0420E940, 0x04210940, 0x04212940, 0x04214940,
    0x04216940, 0x04218940, 0x0421A940, 0x0421C940, 0x0421E940, 0x04202940, 0x04204940, 0x04206940,
    0x04208940, 0x0420A940, 0x0420C940, 0x0420E940, 0x04210940, 0x04212940, 0x04214940, 0x04216940,
    0x04218940, 0x0421A940, 0x0421C940, 0x0421E940, 0x04202940, 0x04204940, 0x04206940, 0x04208940,
    0x0420A940, 0x0420C940, 0x0420E940, 0x04210940, 0x04212940, 0x04214940, 0x00000000, 0x00000000,
    0x43922312, 0x43922312, 0x43922312, 0x43922312, 0x000D2A58, 0x008D0A58, 0xC0000590, 0xE1E00000,
    0x80002F10, 0x43922312, 0x43922312, 0x008CEA58, 0x80002F10, 0x900C9BFB, 0x800000AA, 0xE0C00000,
    0x039C6940, 0x300C2120, 0x028A002A, 0x0280006A, 0x72B04582, 0x627281EF, 0x018C0264, 0xE6100000,
    0x008CB362, 0x624E6213, 0x02AA0326, 0x81EF8C6E, 0x02001BA8, 0x039C8940, 0x04202940, 0xE1C0800C,
    0x04204940, 0x04206940, 0x04208940, 0x0420A940, 0x0420C940, 0x0420E940, 0x04210940, 0x04212940,
    0x04214940, 0x04216940, 0x04218940, 0x0421A940, 0x0421C940, 0x0421E940, 0x04202940, 0x04204940,
    0x04206940, 0x04208940, 0x0420A940, 0x0420C940, 0x0420E940, 0x04210940, 0x04212940, 0x04214940,
    0x04216940, 0x04218940, 0x0421A940, 0x0421C940, 0x0421E940, 0x04202940, 0x04204940, 0x04206940,
    0x04208940, 0x0420A940, 0x0420C940, 0x0420E940, 0x04210940, 0x04212940, 0x04214940, 0x00000000,
    0x43922312, 0x43922312, 0x43922312, 0x43922312, 0x000D2A58, 0x008D0A58, 0xC0000610, 0xE1E00000,
    0x80000B10, 0xC20002AA, 0x43922312, 0x43922312, 0x008CEA58, 0x80000B10, 0x900C9BFB, 0xE1800000,
    0x800000AA, 0x039C6940, 0x30102120, 0x028A002A, 0x0280006A, 0x72B04582, 0x627281EF, 0xEC000000,
    0x018C0264, 0x008CB362, 0x4A1281EF, 0x6A1281EF, 0x8A1281EF, 0xAA1281EF, 0xAA5281EF, 0xEF900000,
]
DATA = [
    0x00001248, 0x0000124C, 0x00001250, 0x00001254, 0x00001258, 0x00001258, 0x00001258, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = struct.pack(f"{endian}{len(WORDS)}I", *WORDS).ljust(0x400, b"\0")
    Path(sys.argv[1]).write_bytes(image + struct.pack(f"{endian}{len(DATA)}I", *DATA))


if __name__ == "__main__":
    main()
