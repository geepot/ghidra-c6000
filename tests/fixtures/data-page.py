#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Start-up code that loads the data page pointer, a function that reads a near global and one that copies DP. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. The words are TI asm6x 8.5.0 output
(-mv6740) for the listing below; the rest is zero, but for the words at 0x118c and 0x11a0.

  1000 boot: MVKL 0x1180,B14 ; MVKH 0x1180,B14      DP = 0x1180
  1008       B f ; ADDKPC r1,B3,4
  1010 r1:   B h ; ADDKPC r2,B3,4
  1018 r2:   B B3 ; NOP 5
  1020 f:    LDW *+B14[3],A4 ; B B3 ; NOP 5         the global at DP + 12 = 0x118c
  1040 h:    MVKL 0x11a0,A9 ; NOP 6                 an interrupt dispatcher's copy of DP,
  1048       MVKH 0x11a0,A9                         its address built over more than five cycles:
  104c       STW B14,*B15--[2] ; LDW *A9,B14        save B14, load the copy,
  1054       NOP 4 ; LDW *++B15[2],B14 ; NOP 4      restore B14
  1060       B B3 ; NOP 5
  118c       0x12345678
  11a0       0x1180                                 the copy of DP

B14 is the data page pointer and every call preserves it (SPRAB89 3.2; SPRU187U 7.3), so f and h
are entered with B14 = 0x1180. A program may switch data pages at run time (SPRU187U 7.1.7), so
C6000 Data Page takes the value only when every other write of B14 provably keeps it: h's load
from 0x11a0, which holds DP and nothing stores to, and h's restore from the stack it saved B14 to.
data-page-other.py puts another value in 0x11a0 and data-page-two.py loads DP twice with
different values: nothing is given there.
"""

from pathlib import Path
import struct
import sys

BOOT = [0x0708C02A, 0x0700006A, 0x00000412, 0x01848162, 0x00000812, 0x01868162, 0x000C0362, 0x00008000]
F = [0x023862E4, 0x000C0362, 0x00008000]
H = [0x0488D028, 0x0000A000, 0x04800068, 0x073C54F6, 0x07240266, 0x00006000, 0x073C52E6, 0x00006000,
     0x000C0362, 0x00008000]


def main(boot=BOOT, copy=0x1180, h=H, extra=None):
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    words = [0] * 0x80
    words[:len(boot)] = boot
    words[8:8 + len(F)] = F
    words[16:16 + len(h)] = h
    for address, word in (extra or {}).items():
        words[(address - 0x1000) // 4] = word
    words[0x18c // 4] = 0x12345678
    words[0x1a0 // 4] = copy
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(b"".join(struct.pack(endian + "I", word) for word in words))


if __name__ == "__main__":
    main()
