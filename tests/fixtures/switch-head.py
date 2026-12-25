#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch in a routine that nothing calls, jumps to or names (dead code a linker keeps, or a routine reached
through an address the image does not hold). Its table of case addresses is a run of words that name code,
so the words alone made each case a function of its own and left the routine undecoded. C6000 Code Pointers
now finds the dispatch (MVKL/MVKH of the table, LDW through it, B to the word) in the undecoded bytes just
before a case, decodes the routine from its entry and makes it a function; C6000 Jump Tables then gives it its
cases. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000), no firmware bytes.
C6000SwitchHeadTest.java prepare declares f and g only. A word that decodes as no instruction stops the
listing after f, so h is not decoded on the way past f's return.

  f      1000  return a + 1
  tbl    1020  c0, c1, c2
  h      102c  a < 3 ? tbl[a]() : 0, with c0, c1, c2 at 104c, 1054, 105c setting 10, 11, 12 and dflt 1064
  join   1068  return
  g      106c  return a

Source:

                .global f
                .sect ".text"
                .nocmp
    f:          ADD     .L1     1,A4,A4
                BNOP    .S2     B3,5
                .word   0ffffffffh
                .align  32
    tbl:        .word   c0, c1, c2

    h:          CMPLTU  .L2X    2,A4,B0             ; out of range
    ||          MV      .S2X    A4,B4
        [B0]    BNOP    .S1     dflt,1
        [!B0]   MVKL    .S2     tbl,B5
        [!B0]   MVKH    .S2     tbl,B5
        [!B0]   LDW     .D2T2   *+B5[B4],B4
                NOP     4
                BNOP    .S2     B4,5
    c0:         BNOP    .S1     join,4
                MVK     .L1     10,A4
    c1:         BNOP    .S1     join,4
                MVK     .L1     11,A4
    c2:         BNOP    .S1     join,4
                MVK     .L1     12,A4
    dflt:       MVK     .L1     0,A4
    join:       BNOP    .S2     B3,5

                .global g                           ; declared: the listing runs on into it from join, as into
    g:          MV      .L1     A4,A5               ; the next function on the image
                BNOP    .S2     B3,5
"""
from pathlib import Path
import struct
import sys

WORDS = [
    0x02102058, 0x008CA362, 0xFFFFFFFF, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0000104C, 0x00001054, 0x0000105C, 0x00105BDB, 0x021016A2, 0x20112120, 0x3288102A, 0x3280006A,
    0x32148AE6, 0x00006000, 0x0090A362, 0x000A8120, 0x0228A358, 0x000A8120, 0x022CA358, 0x000A8120,
    0x0230A358, 0x0200A358, 0x008CA362, 0x02900FD8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(b"".join(struct.pack(endian + "I", word) for word in WORDS))


if __name__ == "__main__":
    main()
