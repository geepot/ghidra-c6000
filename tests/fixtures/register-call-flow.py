#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A host calls a routine through a register, [B0] B B0, with the link set by an ADDKPC in its window, and
the code behind the branch's packet is the host's own. Plain 32-bit fetch packets. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, linked with the command file below and
--unused_section_elimination=off), no firmware bytes. C6000RegisterCallFlowTest.java prepare declares
f and r.

  f     1000  f(a, b): saves B3 ; B0 = b
        100c  [B0] B B0 (c0): the call, to a target no instruction names
        1010  MV A4,A10 ; ADD 1,A4,A4 (c1, c2): behind the branch's packet, f's own
        1018  [B0] ADDKPC back,B3,2 (c3-c5): the routine returns to back
  back  101c  ADD A10,A4,A4 ; restores B3 ; returns
  r     102c  a routine to call

A register branch names no callee (SPRUFE8B B, register form: src2 goes to the PFC), whatever flow it
lists: the test gives it one, to the instruction behind its packet. No function may
start behind its packet: f keeps 1010 to 102b.

WORDS are the linked image's 32-bit words from 0x1000, which the toolchain stores in either byte order
with the same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A host calls through a register: [B0] B B0, with the link set by an ADDKPC in its window. The code behind
    ; the branch's packet is the host's own: the call's delay slots and, after the return, the host's tail.
            .global f, r
            .nocmp
            .sect ".text"
    f:      STW     .D2T2   B3,*B15--[2]
            MV      .L2     B4,B0           ; B0 = the routine (b), or 0
            NOP     1
      [B0]  B       .S2     B0              ; c0: the call, lands at c6
            MV      .L1     A4,A10          ; c1: behind the branch's packet, the host's
            ADD     .L1     1,A4,A4         ; c2
      [B0]  ADDKPC  .S2     back,B3,2       ; c3-c5: the routine returns to back
    back:   ADD     .L1     A10,A4,A4
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            BNOP    .S2     B3,5
    r:      ADD     .L1     2,A4,A4         ; a routine to call
            BNOP    .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BC54F6, 0x00100FDA, 0x00000000, 0x20000362, 0x05100FD8, 0x02102058, 0x21874162,
    0x02114078, 0x01BC52E6, 0x00006000, 0x008CA362, 0x02104058, 0x008CA362, 0x00000000,
    0x00000000, 0x00000000,
]
DATA = [

]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x400 + 4 * len(DATA) if DATA else 4 * len(WORDS))
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    for index, word in enumerate(DATA):
        struct.pack_into(endian + "I", image, 0x400 + 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
