#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A split link warning where the call writes its own link. Usage: IMAGE [be].

Each routine calls g on one way to a label and not on the other, so B3 holds an address of the routine there or its caller's
link. From the label three branches, each in the delay slots of the one before and no two taken together, are latched; one
goes to a jump to h.

  own (1000)    the jump, at 1080, has an ADDKPC in its own delay slots: h returns to 108c whatever B3 held before.
  none (10a0)   control: no such write behind the jump at 1100, so h returns into none or to its caller.
  some (1120)   control: the ADDKPC behind the jump at 1180 runs on B1 only, which nothing here decides.

C6000SplitLinkOwnTest.java prepare declares the functions and makes 1080 the native call C6000 Call Analyzer makes of it
where the code before the label is not decoded yet.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global own, none, some, g, h
            .sect ".text"
    SPLIT   .macro  p, l, m
            CMPEQ   .L1     1,A4,A2
      [A2]  BNOP    .S1     p,5             ; B3 is still the caller's there
            CALLP   .S2     g,B3
            STW     .D2T1   A4,*B14[0]
    p:      CMPEQ   .L1     3,A4,A0
      [A0]  B       .S1     m
            MV      .L1     A0,A2
            CMPEQ   .L1     2,A4,A0
      [A2]  MVK     .L1     0,A0            ; nor with the first
      [A0]  B       .S1     l
      [!A2] MVK     .L1     0,A0
      [A0]  B       .S1     m               ; nor this one: A2 is zero where the first did not go
            NOP     3
            MVK     .S1     5,A7            ; l is reached behind this one
            NOP     1
            MVK     .S1     5,A4
    m:      LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  64
            .endm
    own:    SPLIT   op, ol, om
    ol:     B       .S1     h
            ADDKPC  .S2     oq,B3,3
            MVK     .S1     1,A4
    oq:     STW     .D2T1   A4,*B14[1]
            BNOP    .S1     om,5
            .align  32
    none:   SPLIT   np, nl, nm
    nl:     B       .S1     h
            NOP     4
            MVK     .S1     1,A4
            .align  32
    some:   SPLIT   sp, sl, sm
    sl:     B       .S1     h
      [B1]  ADDKPC  .S2     sq,B3,3
            MVK     .S1     1,A4
    sq:     STW     .D2T1   A4,*B14[1]
            BNOP    .S1     sm,5
            .align  32
    g:      MVK     .S1     7,A4
            BNOP    .S2     B3,5
            .align  32
    h:      MVK     .S1     8,A4
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01102A58, 0xA004A120, 0x10003412, 0x023802F4, 0x00106A58, 0xC0000810, 0x01000FD8, 0x00104A58,
    0xA000A358, 0xC0000C10, 0xB000A358, 0xC0000410, 0x00004000, 0x038002A8, 0x00000000, 0x020002A8,
    0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00002810, 0x01836162, 0x020000A8, 0x023822F4, 0x0FF0A120, 0x00000000, 0x00000000, 0x00000000,
    0x01102A58, 0xA004A120, 0x10002012, 0x023802F4, 0x00106A58, 0xC0000810, 0x01000FD8, 0x00104A58,
    0xA000A358, 0xC0000810, 0xB000A358, 0xC0000410, 0x00004000, 0x038002A8, 0x00000000, 0x020002A8,
    0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00001810, 0x00006000, 0x020000A8, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01102A58, 0xA004A120, 0x10001012, 0x023802F4, 0x00106A58, 0xC0000810, 0x01000FD8, 0x00104A58,
    0xA000A358, 0xC0000810, 0xB000A358, 0xC0000410, 0x00004000, 0x038002A8, 0x00000000, 0x020002A8,
    0x01BC52E6, 0x00006000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000810, 0x41836162, 0x020000A8, 0x023822F4, 0x0FF8A120, 0x00000000, 0x00000000, 0x00000000,
    0x020003A8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02000428, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
