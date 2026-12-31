#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A 16-bit BNOP with its fixed count of five behind a nest of branches. Usage: IMAGE [be].

  d (1000)   the branches at 1008, 100c and 1010 are nested; BNOP 10c0,5 at 1020 (Sbu8, SPRUFE8B F.4: five NOP cycles, not
             an encoded count) ends its own window with its packet.

C6000CompactBnopFiveTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global d, h1
            .sect ".text"
    d:      STW     .D2T2   B3,*B15--[2]
            CMPEQ   .L2X    0,A4,B0
      [B0]  B       .S1     dx
      [!B0] B       .S1     h1
      [B0]  B       .S1     h1              ; lands behind dx's ADDKPC
            NOP     2
            MV      .L1     A8,A4
            ADDKPC  .S2     dr,B3,0
    dr:     BNOP    .S1     dy,5
    ||      MV      .L1     A4,A7
    dx:     MV      .L1     A6,A4
            ADDKPC  .S2     dt,B3,0
    dt:     MV      .L1     A4,A7
            MV      .L1     A6,A4
            MV      .L1     A4,A7
            MV      .L1     A6,A4
            MV      .L1     A4,A7
            MV      .L1     A6,A4
            MV      .L1     A4,A7
            MV      .L1     A6,A4
            .loop   32
            ADD     .L1     A4,9,A4
            .endloop
    dy:     STW     .D2T1   A4,*B14[2]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    h1:     STW     .D2T1   A4,*B14[5]
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00101A5A, 0x20000490, 0x30001C10, 0x20001C10, 0x84062C6E, 0x01880162, 0xE4000000,
    0xE246D40A, 0x02180FD8, 0x01830162, 0x8346E246, 0x8346E246, 0x8346E246, 0x8346E246, 0xEF208001,
    0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058,
    0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058,
    0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058,
    0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058, 0x02112058,
    0x023842F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0238A2F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
