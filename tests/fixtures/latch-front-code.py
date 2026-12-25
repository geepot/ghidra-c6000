#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A nest of branches behind code that does not run into it. Usage: IMAGE [be].

In each, a call goes on A2, a copy of the A0 that the jump before it tests: it lands in the code that jump goes to, with its link
there. In front of the nest stands [A0] B, which has not gone where the code runs on, so A0 is 0 there.

  front (1000)  the code in front always leaves. The jump to the nest at 1030 may be overtaken by the branch before it, and a
                third branch, to a CALLP, is in flight with it: those three are not lifted. The call lands behind 105c.
  runs (10a0)   the code in front runs on into the nest, and the jump to it has that third branch behind it: the nest is
                lifted with its call, or warned, but not taken for right.
  clear (1140)  the code in front runs on, and nothing stands beside the jump: the call lands behind 119c.

C6000LatchFrontCodeTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global front, runs, clear, h, h2
            .sect ".text"
            .nocmp
    CASE    .macro  f, n, j, r, k, x, z, e, first, second, leave
    f:      STW     .D2T2   B3,*B15--[2]
            CMPGT   .L1     A4,A6,A0
            first                           ; front: may go together with the next one, and lands first
            CMPGT   .L1     A4,A7,A0
            CMPGT   .L1     A4,A8,A1
      [A0]  B       .S1     n
            second                          ; still in flight at n
            NOP     5
            CMPEQ   .L1     5,A4,A0
      [A0]  B       .S1     x               ; not gone where the code runs on: A0 is 0 there
            leave                           ; front: always leaves before n
            NOP     5
    n:
      [A0]  B       .S1     j
    ||      MV      .D1     A0,A2
            NOP
            CMPEQ   .L1     7,A4,A0
      [A2]  B       .S1     h               ; lands in j's code, with its link
            NOP     2
            MVK     .S1     1,A5
            STW     .D2T1   A5,*B14[1]
            B       .S1     e
            NOP     5
    j:      MVK     .S1     2,A5
            ADDKPC  .S2     r,B3,1
    r:      STW     .D2T1   A4,*B14[2]
            B       .S1     e
            NOP     5
    k:      CMPEQ   .L1     9,A4,A0
            NOP     4
            B       .S1     e
            NOP     5
    x:      MVK     .S1     3,A5
            STW     .D2T1   A5,*B14[3]
            B       .S1     e
            NOP     5
    z:      CALLP   .S2     h2,B3
    e:      LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
            .endm
            CASE    front, fn, fj, fr, fk, fx, fz, fe, "  [A0]  B       .S1     fk", "  [A1]  B       .S1     fz", "        B       .S1     fe"
            CASE    runs, gn, gj, gr, gk, gx, gz, ge, "        NOP", "  [A1]  B       .S1     gz", "        NOP"
            CASE    clear, hn, hj, hr, hk, hx, hz, he, "        NOP", "        NOP", "        NOP"
    h:      STW     .D2T1   A4,*B14[4]
            BNOP    .S2     B3,5
    h2:     STW     .D2T1   A4,*B14[5]
            BNOP    .S2     B3,5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x001888F8, 0xC0000D90, 0x001C88F8, 0x00A088F8, 0xC0000610, 0x80001190, 0x00008000,
    0x0010AA58, 0xC0000B90, 0x00000E10, 0x00008000, 0xC0000711, 0x010008F0, 0x00000000, 0x0010EA58,
    0xA0003410, 0x00002000, 0x028000A8, 0x02B822F4, 0x00000A10, 0x00008000, 0x02800128, 0x01882162,
    0x023842F4, 0x00000610, 0x00008000, 0x00112A58, 0x00006000, 0x00000610, 0x00008000, 0x028001A8,
    0x02B862F4, 0x00000210, 0x00008000, 0x10002D12, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000,
    0x01BC54F6, 0x001888F8, 0x00000000, 0x001C88F8, 0x00A088F8, 0xC0000610, 0x80001190, 0x00008000,
    0x0010AA58, 0xC0000B90, 0x00000000, 0x00008000, 0xC0000711, 0x010008F0, 0x00000000, 0x0010EA58,
    0xA0002010, 0x00002000, 0x028000A8, 0x02B822F4, 0x00000A10, 0x00008000, 0x02800128, 0x01882162,
    0x023842F4, 0x00000610, 0x00008000, 0x00112A58, 0x00006000, 0x00000610, 0x00008000, 0x028001A8,
    0x02B862F4, 0x00000210, 0x00008000, 0x10001912, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000,
    0x01BC54F6, 0x001888F8, 0x00000000, 0x001C88F8, 0x00A088F8, 0xC0000610, 0x00000000, 0x00008000,
    0x0010AA58, 0xC0000B90, 0x00000000, 0x00008000, 0xC0000711, 0x010008F0, 0x00000000, 0x0010EA58,
    0xA0000C10, 0x00002000, 0x028000A8, 0x02B822F4, 0x00000A10, 0x00008000, 0x02800128, 0x01882162,
    0x023842F4, 0x00000610, 0x00008000, 0x00112A58, 0x00006000, 0x00000610, 0x00008000, 0x028001A8,
    0x02B862F4, 0x00000210, 0x00008000, 0x10000512, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000,
    0x023882F4, 0x008CA362, 0x0238A2F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
