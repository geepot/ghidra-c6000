#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""What is known on a way into a nest of branches, where the jump that comes in is overtaken. Usage: IMAGE [be].

In each, a call goes on A2, one cycle behind a jump on B0; it lands behind the jump's row or in the code that went to.

  over (1000)   the jump to 102c has MVK 0,A2 in its slots, but the branch before it may go as well and lands first: MVK 1,A2 at
                1064 runs then before the jump lands. So A2 is not known at 102c, and the call may go. The two branches and a
                third are not lifted: that one goes to a CALLP.
  alone (1080)  control: the same without the other two. A2 is 0 at 10ac and nothing changes there.
  two (1100)    the code in front of 1120 leaves 0 in A2, and the jump to it brings 1: right for the one is not enough.
  after (1160)  control: what may go before the jump to 1198 lands is a call. Nothing is in flight in a callee, so it does not go
                together with the jump, and A2 is 0 at 1198.

C6000LatchOvertakenJumpTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global over, alone, two, after, h, h2
            .sect ".text"
            .nocmp
    CASE    .macro  f, k, j, n, r1, r2, e, z, first, second
    f:      STW     .D2T2   B3,*B15--[2]
            CMPGT   .L1     A4,A6,A0
            CMPGT   .L2X    B4,A8,B0
            CMPGT   .L2X    B4,A9,B1
            CMPGT   .L1     A4,A7,A1
            first                           ; over: may go together with the next one, and lands first
      [A1]  B       .S1     n
            second                          ; over: goes to a CALLP, which has no latched form, so this nest is not lifted
            MVK     .S1     0,A2
            NOP     5
            B       .S1     e
            NOP     5
    n:
      [B0]  B       .S1     j
      [A2]  B       .S1     h
            NOP     4
            ADDKPC  .S2     r1,B3,0
    r1:     STW     .D2T1   A4,*B14[4]
            B       .S1     e
            NOP     5
    j:      ADDKPC  .S2     r2,B3,0
    r2:     STW     .D2T1   A4,*B14[5]
            B       .S1     e
            NOP     5
    z:      CALLP   .S2     h2,B3
            B       .S1     e
            NOP     5
    k:      MVK     .S1     1,A2            ; runs before the jump to n lands
            NOP     5
            STW     .D2T1   A4,*B14[6]
    e:      LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
            .endm
            CASE    over, ok, oj, on, or1, or2, oe, oz, "  [A0]  B       .S1     ok", "  [B1]  B       .S2     oz"
            CASE    alone, ck, cj, cn, cr1, cr2, ce, cz, "        NOP", "        NOP"
    two:    STW     .D2T2   B3,*B15--[2]
            CMPGT   .L2X    B4,A8,B0
            CMPGT   .L1     A4,A7,A1
      [A1]  B       .S1     tn
            MVK     .S1     1,A2            ; the jump comes with this
            NOP     4
            MVK     .S1     0,A2            ; the code in front of tn with that
            STW     .D2T1   A6,*B14[6]
    tn:
      [B0]  B       .S1     tj
      [A2]  B       .S1     h
            NOP     4
            ADDKPC  .S2     tr1,B3,0
    tr1:    STW     .D2T1   A4,*B14[4]
            B       .S1     te
            NOP     5
    tj:     ADDKPC  .S2     tr2,B3,0
    tr2:    STW     .D2T1   A4,*B14[5]
    te:     LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    after:  STW     .D2T2   B3,*B15--[2]
            CMPGT   .L2X    B4,A8,B0
            CMPGT   .L2X    B4,A9,B1
            CMPGT   .L1     A4,A7,A1
      [!A1] B       .S1     al
            NOP
            MVK     .S1     0,A2
      [B1]  B       .S2     az              ; as in over: not lifted
      [A1]  B       .S1     h
      [!A1] B       .S1     h2              ; goes only with the branch to al, and lands there
            ADDKPC  .S2     ab,B3,3
    ab:     B       .S1     an
            MVK     .S1     0,A2
            NOP     4
    an:
      [B0]  B       .S1     aj
      [A2]  B       .S1     h
            NOP     4
            ADDKPC  .S2     ar1,B3,0
    ar1:    STW     .D2T1   A4,*B14[4]
            B       .S1     ae
            NOP     5
    aj:     ADDKPC  .S2     ar2,B3,0
    ar2:    STW     .D2T1   A4,*B14[5]
            B       .S1     ae
            NOP     5
    al:     ADDKPC  .S2     ab,B3,3
    az:     CALLP   .S2     h2,B3
    ae:     LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    h:      STW     .D2T1   A4,*B14[7]
            BNOP    .S2     B3,5
    h2:     STW     .D2T1   A4,*B14[8]
            BNOP    .S2     B3,5
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x001888F8, 0x002098FA, 0x00A498FA, 0x009C88F8, 0xC0000D10, 0x80000610, 0x40000B92,
    0x01000028, 0x00008000, 0x00000A90, 0x00008000, 0x20000590, 0xA0003810, 0x00006000, 0x01880162,
    0x023882F4, 0x00000690, 0x00008000, 0x01840162, 0x0238A2F4, 0x00000690, 0x00008000, 0x10003512,
    0x00000290, 0x00008000, 0x010000A8, 0x00008000, 0x0238C2F4, 0x01BC52E6, 0x00006000, 0x008CA362,
    0x01BC54F6, 0x001888F8, 0x002098FA, 0x00A498FA, 0x009C88F8, 0x00000000, 0x80000610, 0x00000000,
    0x01000028, 0x00008000, 0x00000A90, 0x00008000, 0x20000590, 0xA0002810, 0x00006000, 0x01880162,
    0x023882F4, 0x00000690, 0x00008000, 0x01840162, 0x0238A2F4, 0x00000690, 0x00008000, 0x10002512,
    0x00000290, 0x00008000, 0x010000A8, 0x00008000, 0x0238C2F4, 0x01BC52E6, 0x00006000, 0x008CA362,
    0x01BC54F6, 0x002098FA, 0x009C88F8, 0x80000410, 0x010000A8, 0x00006000, 0x01000028, 0x0338C2F4,
    0x20000390, 0xA0001810, 0x00006000, 0x01840162, 0x023882F4, 0x00000490, 0x00008000, 0x01880162,
    0x0238A2F4, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x002098FA, 0x00A498FA, 0x009C88F8, 0x90000C90, 0x00000000, 0x01000028, 0x40000D12,
    0x80000C10, 0x90000D10, 0x01836162, 0x00000310, 0x01000028, 0x00006000, 0x20000690, 0xA0000C10,
    0x00006000, 0x01820162, 0x023882F4, 0x00000590, 0x00008000, 0x01860162, 0x0238A2F4, 0x00000590,
    0x00008000, 0x01F36162, 0x10000512, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000,
    0x0238E2F4, 0x008CA362, 0x023902F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
