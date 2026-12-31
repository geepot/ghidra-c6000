#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The && / || idiom in one execute packet: [A0] CMPGT ...,A0 || [!A0] MVK 1,A0. Both members test A0 as it
was at the packet's start (SPRUFE8B 3.6), so exactly one writes A0. Packet staging holds the CMPGT's result
until the MVK has read A0; the commit wrote it back unconditionally, so where the CMPGT did not run it put
the old 0 over the MVK's 1, and p's C lost the a == 0 -> 1 path. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes.
C6000StagedPairCommitTest.java prepare declares p.

  p     1000  A0 = a; [A0] A0 = b < 0 || [!A0] A0 = 1 (1008, 100c); returns A0 ? 1 : 0, i.e. a == 0 || b < 0

Source:

    ; The && / || idiom: [A0] CMPGT ...,A0 || [!A0] MVK 1,A0 in one execute packet (SPRUFE8B 3.6: both test A0 as it
    ; was at the packet's start, so exactly one writes A0). A later [A0] MVK reads the result. Expected: p returns 1
    ; when a == 0, else (b < 0) as 0/1; the C must not lose the a == 0 -> 1 path.
                .global p
                .sect ".text"
                .nocmp
    p:          MV      .L1     A4,A0
    ||          MVK     .S1     0,A3
       [A0]     CMPGT   .L1X    0,B4,A0             ; a != 0: A0 = b < 0
    || [!A0]    MVK     .D1     1,A0                ; a == 0: A0 = 1
                B       .S2     B3
                MV      .L1     A3,A4
       [A0]     MVK     .L1     1,A4
                NOP     3
"""
from pathlib import Path
import struct
import sys

WORDS = [0x00100FD9, 0x01800028, 0xC01018D9, 0xD0002040, 0x000C0362, 0x020C0FD8, 0xC204A358, 0x00004000]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(b"".join(struct.pack(endian + "I", word) for word in WORDS))


if __name__ == "__main__":
    main()
