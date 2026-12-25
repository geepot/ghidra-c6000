#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A call whose execute packet also writes the next callee's argument, as a compact slot after the call.
Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, compact instructions on), linked at 0x1000; no
firmware bytes. WORDS are the linked words as the hardware reads them (a compact word's first slot is
its 16 LSBs in either byte order, SPRUFE8B 3.10.2.3), so big-endian is the same words stored
big-endian. Assembled in two parts (the same tools; assembled with the rest, cl6x compacts user
further): 1000-105f from the first part of the source, 1060-10bf from the second. C6000CallPacketArgsTest.java
prepare marks the six entries.

  g     1000  returns 6 in A4
  take  1020  stores its argument A4
  user  1040  CALLP g ; MV A10,B4 || CALLP take || MVK 11,A4 (16-bit, after the call in its packet)
  g7    1060  returns 7 in A4
  skip  1080  returns, reads nothing
  user2 10a0  CALLP g7 ; CALLP skip || MVK 11,A4 (16-bit) ; MV A4,A0: the MV reads the MVK's 11 (the packet
              ends before it), not g7's A4

A call starts after its whole execute packet (SPRUFE8B 3.4), so take reads the MVK's 11, not g's A4:
no caller uses g's A4, and g gets no return; user2's MV reads 11 (the packet before it wrote A4), so g7 gets
none either. Ghidra gives this CALLP no delay-slot depth (its one 16-bit
slot rounds to 0 slots, see compact-window-follow), so the MVK follows the call as an ordinary
instruction of its packet.

Source:

            .global g, take, user
            .sect ".text"
    g:      MVK     .S1     6,A4
            BNOP    .S2     B3,5
            .align  32
    take:   STW     .D2T1   A4,*B14[0]
            BNOP    .S2     B3,5
            .align  32
    user:   STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     g,B3
            MV      .L2X    A10,B4
    ||      CALLP   .S2     take,B3
    ||      MVK     .L1     11,A4
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32

    Second part (.global g7, skip, user2; linked at 0x1060):

    g7:     MVK     .S1     7,A4
            BNOP    .S2     B3,5
            .align  32
    skip:   BNOP    .S2     B3,5
            .align  32
    user2:  STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     g7,B3
            CALLP   .S2     skip,B3
    ||      MVK     .L1     11,A4
            MV      .L1     A4,A0
      [A0]  STW     .D2T1   A0,*B14[1]
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
            .align  32
"""

from pathlib import Path
import struct
import sys
WORDS = [
    0xA1EFC212, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0200000,
    0x023802F4, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFF812, 0x02281FDB, 0x1FFFFC13, 0x71F76E26, 0xA1EF6C6E, 0x00000000, 0xE6000000,
    0xA1EFE212, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0200000,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFF812, 0x1FFFFC13, 0x02466E26, 0xC03822F4, 0x6C6E71F7, 0x008CA362, 0xE5000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(4 * len(WORDS))
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
