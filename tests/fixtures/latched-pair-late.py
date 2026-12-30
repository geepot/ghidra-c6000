#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Is the register two latched branches in a row read still being written? Usage: IMAGE [be].

  f (1000)   A1 is loaded, and NOP 4 waits for it: both branches read the loaded value, so the second (100c) records the
             first one's latch, negated (c_lcopy 1).
  k (1040)   control: NOP 3. The first branch issues in the load's last delay slot and reads the old A1, the second (104c)
             the new one: each keeps a test of its own (c_lcopy 0).
  m (1080)   control: MPYDP writes A1 after nine delay slots. The first branch issues in the last of them, the second (1090)
             reads the product (c_lcopy 0).

C6000LatchedPairLateTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global f, k, m
            .sect ".text"
    f:
            LDW     .D1T1   *A4,A1
            NOP     4
      [!A1] B       .S1     fx
      [ A1] B       .S1     fy
            ADD     .L1     A6,1,A6
            NOP     5
            STW     .D2T1   A6,*B14[1]
            BNOP    .S2     B3,5
    fx:     ADD     .L1     A6,2,A6
            ADD     .L1     A6,4,A6
            NOP     5
            STW     .D2T1   A6,*B14[2]
            BNOP    .S2     B3,5
    fy:     STW     .D2T1   A6,*B14[3]
            BNOP    .S2     B3,5
            .align  32
    k:
            LDW     .D1T1   *A4,A1
            NOP     3
      [!A1] B       .S1     kx
      [ A1] B       .S1     ky
            ADD     .L1     A6,1,A6
            NOP     5
            STW     .D2T1   A6,*B14[1]
            BNOP    .S2     B3,5
    kx:     ADD     .L1     A6,2,A6
            ADD     .L1     A6,4,A6
            NOP     5
            STW     .D2T1   A6,*B14[2]
            BNOP    .S2     B3,5
    ky:     STW     .D2T1   A6,*B14[3]
            BNOP    .S2     B3,5
            .align  32
    m:
            MPYDP   .M1     A7:A6,A5:A4,A1:A0
            NOP     7
            NOP
      [!A1] B       .S1     mx
      [ A1] B       .S1     my
            ADD     .L1     A6,1,A6
            NOP     5
            STW     .D2T1   A6,*B14[1]
            BNOP    .S2     B3,5
    mx:     ADD     .L1     A6,2,A6
            ADD     .L1     A6,4,A6
            NOP     5
            STW     .D2T1   A6,*B14[2]
            BNOP    .S2     B3,5
    my:     STW     .D2T1   A6,*B14[3]
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00900264, 0x00006000, 0x90000410, 0x80000690, 0x03182058, 0x00008000, 0x033822F4, 0x008CA362,
    0x03184058, 0x03188058, 0x00008000, 0x033842F4, 0x008CA362, 0x033862F4, 0x008CA362, 0x00000000,
    0x00900264, 0x00004000, 0x90000410, 0x80000690, 0x03182058, 0x00008000, 0x033822F4, 0x008CA362,
    0x03184058, 0x03188058, 0x00008000, 0x033842F4, 0x008CA362, 0x033862F4, 0x008CA362, 0x00000000,
    0x0010C700, 0x0000C000, 0x00000000, 0x90000490, 0x80000710, 0x03182058, 0x00008000, 0x033822F4,
    0x008CA362, 0x03184058, 0x03188058, 0x00008000, 0x033842F4, 0x008CA362, 0x033862F4, 0x008CA362,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
