#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Functions whose prototype follows from what they and their caller do (SPRAB89B 3.3, 3.4). Usage: IMAGE [be].

  add    1000  A4 + B4 in A4: two arguments; u stores the result
  sink   1020  stores A4: one argument; u writes A4 anew behind the call, so there is no result
  wide   1040  the word at *A4, plus one, in A4 and its sign in A5: one argument, a result in A5:A4, both halves stored by u
  named  1060  as add, but the test gives it a signature of its own, with one argument: it stays (control)
  jumps  1080  goes on through a register, so what it passes on is not known: it gets no signature (control)
  u      10a0  calls the five
  hop    1100  jumps on to clob, so B4 does not survive a call to it
  clob   1120  writes B4
  ping   1140  calls pong, then clob
  pong   1160  calls ping, so B4 does not survive a call to it either, whichever of the two is asked about first

C6000PrototypesTest.java prepare declares them.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global add, sink, wide, named, jumps, u
            .sect ".text"
            .nocmp
    add:    ADD     .L1X    A4,B4,A4
            BNOP    .S2     B3,5
            .align  32
    sink:   STW     .D2T1   A4,*+B14[1]
            BNOP    .S2     B3,5
            .align  32
    wide:   LDW     .D1T1   *A4[0],A5
            NOP     4
            ADD     .L1     A5,1,A4
            SHR     .S1     A5,31,A5
            BNOP    .S2     B3,5
            .align  32
    named:  ADD     .L1X    A4,B4,A4
            BNOP    .S2     B3,5
            .align  32
    jumps:  LDW     .D2T2   *+B14[2],B0
            NOP     4
            BNOP    .S2     B0,5
            .align  32
    u:      STW     .D2T2   B3,*B15--[2]
            MVK     .S1     3,A4
    ||      MVK     .L2     4,B4
            CALLP   .S2     add,B3
            STW     .D2T1   A4,*+B14[3]
            MVK     .S1     5,A4
            CALLP   .S2     sink,B3
            MVK     .S1     6,A4
            CALLP   .S2     wide,B3
            STW     .D2T1   A4,*+B14[4]
            STW     .D2T1   A5,*+B14[5]
            MVK     .S1     7,A4
    ||      MVK     .L2     1,B4
            CALLP   .S2     named,B3
            STW     .D2T1   A4,*+B14[6]
            MVK     .S1     8,A4
            CALLP   .S2     jumps,B3
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
    hop:    B       .S2     clob
            NOP     5
            .align  32
    clob:   MVK     .L2     4,B4
            BNOP    .S2     B3,5
            .align  32
    ping:   CALLP   .S2     pong,B3
            CALLP   .S2     clob,B3
            BNOP    .S2     B3,5
            .align  32
    pong:   CALLP   .S2     ping,B3
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x02109078, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x023822F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02900264, 0x00006000, 0x02142058, 0x0297EDA0, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
    0x02109078, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x003842E6, 0x00006000, 0x0080A362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x020001A9, 0x0210A35A, 0x1FFFEC12, 0x023862F4, 0x020002A8, 0x1FFFF012, 0x02000328,
    0x1FFFF012, 0x023882F4, 0x02B8A2F4, 0x020003A9, 0x0204A35A, 0x1FFFF412, 0x0238C2F4, 0x02000428,
    0x1FFFF412, 0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000412, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0210A35A, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x10000412, 0x1FFFFC12, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x1FFFFC12, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
