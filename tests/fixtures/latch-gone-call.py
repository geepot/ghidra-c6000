#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A way into a nest of calls past a latched call that did not go on it. Usage: IMAGE [be].

  f (1000)  [A0] B fx, then [A2] B s on a copy of A0: s is called only where the branch to fx went. Past them [A0] B fl on
            a new A0, with [!A0] B t in its delay slots. At fl (1048), [A0] BNOP fe leaves before the packet at f3 (105c). So
            [!A0] B t always lands behind the ADDKPC at 1058, and [A0] B u lands past fe (1068), never at 105c. Taking s
            as called on the way to fl loses that A0 at the branch to t is the one [A0] BNOP fe tested (SPRUFE8B 3.6, 4.2.6).
  g (1080)  the same without the call of s. Control: 10d8 and 10dc as 1058 and 105c.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked at 0x1000; checked with TI dis6x), no firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000.
Source:

            .global f, g, s, t, u
            .sect ".text"
    f:      STW     .D2T2   B3,*B15--[2]
            MV      .L1     A4,A0
            MV      .L1     A0,A2           ; c0
    ||[A0]  B       .S1     fx
    ||[!A0] LDW     .D1T1   *+A10[1],A3
      [A2]  B       .S1     s               ; c1: not taken where the code goes on
            MVK     .S1     1,A5            ; c2
            NOP     2
            CMPEQ   .L1     0,A3,A0         ; c5
      [A0]  B       .S1     fl             ; c6: not where the branch to fx went
      [!A0] B       .S1     t               ; c7: called behind the ADDKPC below
            NOP     3
      [A0]  CMPEQ   .L1     1,A3,A0         ; c11: another A0 at fl
            ADDKPC  .S2     f1,B3,0
    f1:     BNOP    .S1     fl,5
    fx:     ADDKPC  .S2     f2,B3,0        ; the call of s returns here
    f2:     STW     .D2T1   A4,*B14[0]
            NOP     1
    fl:[A0]  BNOP    .S1     fe,0           ; d0
      [!A0] B       .S1     t               ; d1: always lands behind the ADDKPC below
      [A0]  B       .S1     u               ; d2: lands past fe
            NOP     3
            ADDKPC  .S2     f3,B3,0        ; d6
    f3:     B       .S1     u
            NOP     3
    fe:     MVK     .S1     2,A5
            ADDKPC  .S2     f4,B3,0
    f4:     STW     .D2T1   A4,*B14[1]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    g:      STW     .D2T2   B3,*B15--[2]
            MV      .L1     A4,A0
            MV      .L1     A0,A2           ; c0
    ||[A0]  B       .S1     gx
    ||[!A0] LDW     .D1T1   *+A10[1],A3
            NOP     1                       ; c1
            MVK     .S1     1,A5            ; c2
            NOP     2
            CMPEQ   .L1     0,A3,A0         ; c5
      [A0]  B       .S1     gl             ; c6: not where the branch to gx went
      [!A0] B       .S1     t               ; c7: called behind the ADDKPC below
            NOP     3
      [A0]  CMPEQ   .L1     1,A3,A0         ; c11: another A0 at gl
            ADDKPC  .S2     g1,B3,0
    g1:     BNOP    .S1     gl,5
    gx:     ADDKPC  .S2     g2,B3,0        ; the call of s returns here
    g2:     STW     .D2T1   A4,*B14[0]
            NOP     1
    gl:[A0]  BNOP    .S1     ge,0           ; d0
      [!A0] B       .S1     t               ; d1: always lands behind the ADDKPC below
      [A0]  B       .S1     u               ; d2: lands past ge
            NOP     3
            ADDKPC  .S2     g3,B3,0        ; d6
    g3:     B       .S1     u
            NOP     3
    ge:     MVK     .S1     2,A5
            ADDKPC  .S2     g4,B3,0
    g4:     STW     .D2T1   A4,*B14[1]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    s:      MVK     .S1     7,A4
            BNOP    .S2     B3,5
            .align  32
    t:      MVK     .S1     8,A4
            BNOP    .S2     B3,5
            .align  32
    u:      MVK     .S1     9,A4
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00100FD8, 0x01000FD9, 0xC0000791, 0xD1A82264, 0xA0002010, 0x028000A8, 0x00002000,
    0x000C0A58, 0xC0000510, 0xD0002010, 0x00004000, 0xC00C2A58, 0x01860162, 0x000AA120, 0x01880162,
    0x023802F4, 0x00000000, 0xC0090120, 0xD0001C10, 0xC0002010, 0x00004000, 0x01870162, 0x00002010,
    0x00004000, 0x02800128, 0x01830162, 0x023822F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000,
    0x01BC54F6, 0x00100FD8, 0x01000FD9, 0xC0000791, 0xD1A82264, 0x00000000, 0x028000A8, 0x00002000,
    0x000C0A58, 0xC0000510, 0xD0001010, 0x00004000, 0xC00C2A58, 0x01860162, 0x000AA120, 0x01880162,
    0x023802F4, 0x00000000, 0xC0090120, 0xD0000C10, 0xC0001010, 0x00004000, 0x01870162, 0x00001010,
    0x00004000, 0x02800128, 0x01830162, 0x023822F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000,
    0x020003A8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02000428, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x020004A8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
