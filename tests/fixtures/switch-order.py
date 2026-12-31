#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Two switches that share a case, the first one's function long. Usage: IMAGE [be].

  f (1000)    a switch over 0..3 with its table at 2820, and a long run of arithmetic behind its range check
  g (27bc)    a short function with a switch over 0..3 and its table at 2830; case 3 is sh (27f8), as in f

Each switch gives sh a label, and the one put in first keeps the primary one. With a thread for each, g's decompile ends
first. C6000SwitchOrderTest.java analyzes the image with several thread counts and compares the programs.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes. The words of the .loop are here once. Source:

            .global f, g
            .sect ".text"
    f:     CMPLTU  .L1     3,A4,A0
      [A0]  B       .S1     long
            NOP     5
            MVKL    .S1     tf,A3
            MVKH    .S1     tf,A3
            LDW     .D1T1   *+A3[A4],A3
            NOP     4
            B       .S2X    A3
            NOP     5
    ca0:     STW     .D2T1   A5,*B14[1]
            B       .S2     B3
            NOP     5
    ca1:     STW     .D2T1   A5,*B14[2]
            B       .S2     B3
            NOP     5
    long:     MV      .L1     A4,A6
            .loop   250                     ; long, so its decompile ends last
            MPYLI   .M1     A6,A8,A7:A6
            ADD     .L1     A9,1,A9
            XOR     .S1     A8,A9,A8
            CMPLT   .L1     A6,A8,A0
      [A0]  ADD     .L1     A4,A6,A6
      [!A0] SUB     .L1     A6,A4,A8
            .endloop
    ret:     STW     .D2T1   A5,*B14[3]
            B       .S2     B3
            NOP     5
    g:     CMPLTU  .L1     3,A4,A0
      [A0]  B       .S1     cb1
            NOP     5
            MVKL    .S1     tg,A3
            MVKH    .S1     tg,A3
            LDW     .D1T1   *+A3[A4],A3
            NOP     4
            B       .S2X    A3
            NOP     5
    cb0:     STW     .D2T1   A5,*B14[4]
            B       .S2     B3
            NOP     5
    cb1:     STW     .D2T1   A5,*B14[5]
            B       .S2     B3
            NOP     5
    sh:     STW     .D2T1   A5,*B14[6]
            B       .S2     B3
            NOP     5
            .align  32
    tf:     .word   ca0, ca1, ca0, sh
    tg:     .word   cb0, cb1, cb0, sh
"""

from pathlib import Path
import struct
import sys

HEAD = [
    0x00106BD8, 0xC0000790, 0x00008000, 0x01941028, 0x01800068, 0x018C8A64, 0x00006000, 0x000C1362,
    0x00008000, 0x02B822F4, 0x000C0362, 0x00008000, 0x02B842F4, 0x000C0362, 0x00008000, 0x03100FD8,
]
LOOP = [
    0x0320C570, 0x04A42058, 0x042502E0, 0x0020CAF8, 0xC3188078, 0xD410C0F8,
]
TAIL = [
    0x02B862F4, 0x000C0362, 0x00008000, 0x00106BD8, 0xC0000590, 0x00008000, 0x01941828, 0x01800068,
    0x018C8A64, 0x00006000, 0x000C1362, 0x00008000, 0x02B882F4, 0x000C0362, 0x00008000, 0x02B8A2F4,
    0x000C0362, 0x00008000, 0x02B8C2F4, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00001024, 0x00001030, 0x00001024, 0x000027F8,
    0x000027E0, 0x000027EC, 0x000027E0, 0x000027F8,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    words = HEAD + LOOP * 250 + TAIL
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(words)}I", *words))


if __name__ == "__main__":
    main()
