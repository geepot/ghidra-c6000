#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Results in flight that a floating-point instruction writes or reads, and register pairs. Usage: IMAGE [be].

A single-precision result lands three delay slots after its instruction, a load's four (SPRUFE8B 3.4, Tables 4-10 and 4-13). A
double-precision result writes its low word one cycle before its high word, and ADDDP reads the low words in its first cycle and
the high ones in its second (Table 3-8, 4.2.11, 4.2.14). Nothing was held for these: each wrote at once, over what was not read yet.

  pairs (1000)  three LDDW in flight into A9:A8, each multiplied in the cycle it lands.
  mults (1034)  three MPYSP in flight into A3, each stored as it lands.
  reuse (1064)  A4 is an address while the product into A5:A4 is in flight: the product's low word was lost.
  accum (1098)  a software loop with a term and the next factor in flight into A5; the factor lands behind the end of the body.
  order (10e0)  control: ADDDP reads A8 a cycle before A9, and A9's load lands in between: both loaded words are read.
  once  (1100)  control: one product, read after it lands: nothing is held.
  into  (111c)  control: a jump comes in between the products and their reads; nothing is held, and there is a warning now.

C6000LateWordsTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global pairs, mults, reuse, accum, order, once, into
            .sect   ".text"
            .nocmp
    pairs:  LDDW    .D1T1   *A4[0],A9:A8
            LDDW    .D1T1   *A4[1],A9:A8
            LDDW    .D1T1   *A4[2],A9:A8
            NOP     2
            MPYSP   .M1     A9,A8,A16
            MPYSP   .M1     A9,A8,A17
            MPYSP   .M1     A9,A8,A18
            NOP     3
            STW     .D1T1   A16,*A6[0]
            STW     .D1T1   A17,*A6[1]
            STW     .D1T1   A18,*A6[2]
            B       .S2     B3
            NOP     5
    mults:  LDDW    .D1T1   *A4[0],A9:A8
            LDDW    .D1T1   *A4[1],A17:A16
            NOP     4
            MPYSP   .M1     A8,A9,A3
            MPYSP   .M1     A16,A17,A3
            MPYSP   .M1     A8,A17,A3
            NOP     1
            STW     .D1T1   A3,*A6[0]
            STW     .D1T1   A3,*A6[1]
            STW     .D1T1   A3,*A6[2]
            B       .S2     B3
            NOP     5
    reuse:  LDDW    .D1T1   *A4[0],A9:A8
            NOP     4
            MPYDP   .M1     A9:A8,A9:A8,A5:A4
            NOP     3
            ADD     .L1     8,A6,A4         ; the address, before the product's low word lands
            LDW     .D1T1   *A4[0],A7
            NOP     4
            ADDDP   .L1     A9:A8,A5:A4,A5:A4
            NOP     6
            STDW    .D1T1   A5:A4,*A6[0]
            STW     .D1T1   A7,*A6[2]
            B       .S2     B3
            NOP     5
    accum:  MVC     .S2     B4,ILC
            ZERO    .L1     A7
    ||      MV      .S1X    B6,A9
            LDW     .D1T1   *A6[0],A5
            NOP     5
            SPLOOP  8
            LDW     .D1T1   *A4++[1],A3
            NOP     4
            MPYSP   .M1     A3,A5,A5        ; the term, read by the ADDSP
            NOP     1
            MPYSP   .M1     A5,A9,A5        ; the next factor, from the A5 before the term, landing behind the loop's end
            NOP     1
            SPKERNEL 0,0
    ||      ADDSP   .L1     A5,A7,A7
            NOP     6
            STW     .D1T1   A7,*A6[1]
            B       .S2     B3
            NOP     5
    order:  LDW     .D1T1   *A6[0],A8
            LDW     .D1T1   *A6[1],A9
            NOP     3
            ADDDP   .L1     A9:A8,A9:A8,A17:A16
            NOP     6
            STDW    .D1T1   A17:A16,*A6[1]
            B       .S2     B3
            NOP     5
    once:   LDDW    .D1T1   *A4[0],A9:A8
            NOP     4
            MPYSP   .M1     A9,A8,A3
            NOP     3
            STW     .D1T1   A3,*A6[0]
            B       .S2     B3
            NOP     5
    into:   LDDW    .D1T1   *A4[0],A9:A8
            MV      .L1     A8,A0
            NOP     3
      [A0]  BNOP    .S1     inl,5
            MPYSP   .M1     A8,A9,A3
            MPYSP   .M1     A9,A9,A3
    inl:    NOP     2
            STW     .D1T1   A3,*A6[0]
            STW     .D1T1   A3,*A6[1]
            B       .S2     B3
            NOP     5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x04100364, 0x04102364, 0x04104364, 0x00002000, 0x08212E00, 0x08A12E00, 0x09212E00, 0x00004000,
    0x08180274, 0x08982274, 0x09184274, 0x000C0362, 0x00008000, 0x04100364, 0x08102364, 0x00006000,
    0x01A50E00, 0x01C60E00, 0x01C50E00, 0x00000000, 0x01980274, 0x01982274, 0x01984274, 0x000C0362,
    0x00008000, 0x04100364, 0x00006000, 0x02210700, 0x00004000, 0x02190058, 0x03900264, 0x00006000,
    0x02110318, 0x0000A000, 0x02180344, 0x03984274, 0x000C0362, 0x00008000, 0x069003A2, 0x0380A359,
    0x049816A0, 0x02980264, 0x00008000, 0x03838000, 0x01903664, 0x00006000, 0x02946E00, 0x00000000,
    0x02A4AE00, 0x00000000, 0x00034001, 0x039CA218, 0x0000A000, 0x03982274, 0x000C0362, 0x00008000,
    0x04180264, 0x04982264, 0x00004000, 0x08210318, 0x0000A000, 0x08182344, 0x000C0362, 0x00008000,
    0x04100364, 0x00006000, 0x01A12E00, 0x00004000, 0x01980274, 0x000C0362, 0x00008000, 0x04100364,
    0x00200FD8, 0x00004000, 0xC005A120, 0x01A50E00, 0x01A52E00, 0x00002000, 0x01980274, 0x01982274,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
