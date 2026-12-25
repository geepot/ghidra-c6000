#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A delay slot that is decoded while its branch is not. Usage: IMAGE [be].

  f (1000)   the listing has the slot 1014 and not its branch 1010, nor anything behind it: the code at 1018 and 1024 is reached
             by that branch only. Ghidra adds slots before their branch and can stop between them; whether it does depends
             on the order code is reached in, so the test makes that listing itself.
             Before that, a decode of 1000 to 1013 as straight-line code fails, as 1010 has a window: every instruction must
             be there again afterwards, the slot 1014 past the end too, which clearing 1010 also clears.
  g (1060)   control: the slot 106c, behind undecoded words nothing goes to: they stay as they are.

C6000SlotWithoutBranchTest.java prepare declares the functions and makes the listing.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global f, g, h
            .sect ".text"
    f:      MV      .L1X    B3,A10
            CMPEQ   .L1     0,A4,A0
            CMPEQ   .L2X    1,A4,B0
      [A0]  BNOP    .S1     fx,5
    fa:
      [!B0] B       .S1     fy
    ||      ADD     .L1     A4,3,A4
            NOP     5
            MVK     .L1     7,A4
            BNOP    .S1     fx,5
    fy:     ADD     .L1     A4,1,A4
            CALLP   .S2     h,B3
            BNOP    .S1     fx,5
            .align  32
    fx:     MV      .L2X    A10,B3
            BNOP    .S2     B3,5
            .align  32
    g:      BNOP    .S2     B3,5
            .word   0x00000000
    gb:     BNOP    .S1     f,0
    ||      ADD     .L1     A4,3,A4
            .align  32
    h:      STW     .D2T1   A4,*B14[1]
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x050C1FD8, 0x00100A58, 0x00103A5A, 0xC010A120, 0x30000491, 0x02106058, 0x00008000, 0x021CA358,
    0x0008A120, 0x02102058, 0x10000C12, 0x0008A120, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01A81FDA, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x008CA362, 0x00000000, 0x0FE80121, 0x02106058, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x023822F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
