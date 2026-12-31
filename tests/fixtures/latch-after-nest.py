#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A branch that native lifting runs right until the nest after it is latched. Usage: IMAGE [be].

  w (1000)   a wait: [!A0] B wx at 1018 has [A0] B h, a call, in its window, and native lifting runs the two right. The
             wait goes round again by [!B0] BNOP wl at 1034, with [!A0] B wx at 1040 in flight where it lands. Once that
             nest is latched, the branch at 1018 is not latched with the others, and it must be latched too.
  h (1060), x (1080)   the callees.

C6000LatchAfterNestTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

                .global w, h, x
                .sect ".text"
    w:          STW     .D2T2   B3,*B15--[2]
                LDW     .D2T2   *B14[0],B0
                MVK     .S1     100,A10
                NOP     4
          [B0]  BNOP    .S1     wx,4            ; the flag is up already: out
          [!B0] ADD     .L1     A10,-1,A0
    wt:   [!A0] B       .S2     wx              ; the count ran out: out
    wl:   [A0]  B       .S1     h               ; issued in the window before it; the wait comes back here
                NOP     4
                ADDKPC  .S2     wr,B3,0
    wr:         LDW     .D2T2   *B14[0],B0
                ADD     .L1     A10,-1,A0
                NOP     4
          [!B0] BNOP    .S1     wl,3            ; round again, with the next branch in flight
          [!B0] MV      .L1     A0,A10
    ||    [B0]  MVK     .S1     1,A0
          [!A0] B       .S1     wx              ; in flight at wl
    wx:         CALLP   .S2     x,B3
                LDW     .D2T2   *++B15[2],B3
                NOP     4
                BNOP    .S2     B3,5
                .align  32
    h:          STW     .D2T1   A10,*B14[4]
                BNOP    .S2     B3,5
                .align  32
    x:          STW     .D2T1   A10,*B14[5]
                BNOP    .S2     B3,5
                .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x003802E6, 0x05003228, 0x00006000, 0x20118120, 0x302BE058, 0xD0000892, 0xC0000C10,
    0x00006000, 0x01820162, 0x003802E6, 0x002BE058, 0x00006000, 0x3FFF6120, 0x35000FD9, 0x200000A8,
    0xD0000090, 0x10000812, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
    0x053882F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0538A2F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
