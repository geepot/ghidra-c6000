#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Several results in flight into one register, each read in the cycle it lands. Usage: IMAGE [be].

A load is written in E5 (SPRUFE8B 3.4, 4.2: four delay slots), so loads into A3 in successive cycles give it one value after
the other. One waiting result per register (C6000_NEW_A3) cannot hold them all: a load was then written as it issued, over
the one before it.

  three (1000)  stores p[0], p[1], p[2] in q[0], q[1], q[2]; loop (1024) the same in an SPLOOP.
  pred  (10a4)  the second load is predicated: where it does not run, q[1] is p[0].
  chain (10cc)  an SPLOOPD in which A3 is also written at once and is the address of the last load, before any other lands.
  two   (1058)  control: two loads; the first is written at once and the second held, as before.
  into  (1074)  control: a jump comes in between the loads and their reads; nothing is held and the warning stays.

C6000LateQueueTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global three, loop, two, into, pred, chain
            .sect ".text"
            .nocmp
    three:  LDW     .D1T1   *A4[0],A3
            LDW     .D1T1   *A4[1],A3
            LDW     .D1T1   *A4[2],A3
            NOP     2
            STW     .D1T1   A3,*A6[0]
            STW     .D1T1   A3,*A6[1]
            STW     .D1T1   A3,*A6[2]
            B       .S2     B3
            NOP     5
    loop:   MVC     .S2     B4,ILC
            NOP     3
            SPLOOP  8
            LDW     .D1T1   *A4[0],A3
            LDW     .D1T1   *A4[1],A3
            LDW     .D1T1   *A4[2],A3
            NOP     2
            STW     .D1T1   A3,*A6[0]
            STW     .D1T1   A3,*A6[1]
            STW     .D1T1   A3,*A6[2]
            SPKERNEL 0,0
            B       .S2     B3
            NOP     5
    two:    LDW     .D1T1   *A4[0],A3
            LDW     .D1T1   *A4[1],A3
            NOP     3
            STW     .D1T1   A3,*A6[0]
            STW     .D1T1   A3,*A6[1]
            B       .S2     B3
            NOP     5
    into:   MV      .L1     A8,A0
            MVK     .S1     7,A3
      [A0]  BNOP    .S1     inl,5
            LDW     .D1T1   *A4[0],A3
            LDW     .D1T1   *A4[1],A3
            LDW     .D1T1   *A4[2],A3
    inl:    NOP     2                       ; entered with nothing in flight too
            STW     .D1T1   A3,*A6[0]
            STW     .D1T1   A3,*A6[1]
            STW     .D1T1   A3,*A6[2]
            B       .S2     B3
            NOP     5
    pred:   MV      .L1     A8,A0
            LDW     .D1T1   *A4[0],A3
      [A0]  LDW     .D1T1   *A4[1],A3       ; may not run: q[1] is then p[0]
            LDW     .D1T1   *A4[2],A3
            NOP     2
            STW     .D1T1   A3,*A6[0]
            STW     .D1T1   A3,*A6[1]
            STW     .D1T1   A3,*A6[2]
            B       .S2     B3
            NOP     5
    chain:  MVC     .S2     B4,ILC
            ADD     .L2X    12,A6,B7
            NOP     3
            SPLOOPD 8
    ||      MV      .L1     A4,A5
    ||      MV      .S1     A6,A7
            LDW     .D1T1   *A5[0],A3
            LDW     .D1T1   *A5[1],A3
            LDW     .D1T1   *A5[2],A3
            MV      .L1     A5,A3           ; read in the next cycle, before any of the loads lands
            LDW     .D1T1   *A3[3],A3
            STW     .D1T1   A3,*A7[0]
            STW     .D1T1   A3,*A7[1]
            STW     .D1T1   A3,*A7[2]
    ||      ADDK    .S1     16,A5
            ADDK    .S1     16,A7
            MV      .L2X    A3,B8
            SPKERNEL 0,0
    ||      STW     .D2T2   B8,*B7++[4]
            B       .S2     B3
            NOP     5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01900264, 0x01902264, 0x01904264, 0x00002000, 0x01980274, 0x01982274, 0x01984274, 0x000C0362,
    0x00008000, 0x069003A2, 0x00004000, 0x03838000, 0x01900264, 0x01902264, 0x01904264, 0x00002000,
    0x01980274, 0x01982274, 0x01984274, 0x00034000, 0x000C0362, 0x00008000, 0x01900264, 0x01902264,
    0x00004000, 0x01980274, 0x01982274, 0x000C0362, 0x00008000, 0x00200FD8, 0x018003A8, 0xC00BA120,
    0x01900264, 0x01902264, 0x01904264, 0x00002000, 0x01980274, 0x01982274, 0x01984274, 0x000C0362,
    0x00008000, 0x00200FD8, 0x01900264, 0xC1902264, 0x01904264, 0x00002000, 0x01980274, 0x01982274,
    0x01984274, 0x000C0362, 0x00008000, 0x069003A2, 0x0399905A, 0x00004000, 0x0383A001, 0x02900FD9,
    0x039806A0, 0x01940264, 0x01942264, 0x01944264, 0x01940FD8, 0x018C6264, 0x019C0274, 0x019C2274,
    0x019C4275, 0x02800850, 0x03800850, 0x040C1FDA, 0x00034001, 0x041C96F6, 0x000C0362, 0x00008000,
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
