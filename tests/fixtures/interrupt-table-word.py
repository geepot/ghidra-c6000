#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An interrupt service table that ISTP is pointed at from an initialized word, not from PCE1. Usage: IMAGE [be].

f loads the table's address from the word at 103c into B5 and writes it into ISTP (set, 101c). Two paths reach
set, and both load it: where [!A1] BNOP set goes, its packet-mate [!A1] LDW runs; where it falls, [A1] LDW runs
(SPRUFE8B 3.6). The table, tbl at 1400, is 16 fetch packets on a 1K-byte boundary (5.1.2.2) that nothing else
names: vector 0 branches to f, so it passes for no subroutine; vector 4 branches to h4 (1040), vector 15 to
itself; the rest return. So the sixteen packets from 1400 are vectors, vector_RESET to vector_INT15, and h4 is
code. Behind the table, at 1600, are two words of data: the last vector's delay slots do not run on into them.

Control g (1024) writes a constant into ISTP that names f: decoded code on a 1K-byte boundary. A table may be
copied to such an address at run time first (5.1.2.2, Example 5-1), so what the image holds there says nothing
of the table: no vectors at 1000.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000), no firmware bytes.
The shape is one a compiled firmware image has: start-up code that loads the table's address from an
initialized variable on two paths. C6000InterruptTableWordTest.java prepare declares f and g.

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either byte order.

Source:

            .global f, g
            .sect ".text"
            .nocmp
    f:      MVKL    .S1     word,A9
    ||      MV      .L1     A4,A1
            MVKH    .S1     word,A9
      [!A1] BNOP    .S2     set,5
    ||[!A1] LDW     .D1T2   *+A9[1],B5
      [A1]  LDW     .D1T2   *+A9[1],B5
            NOP     4
    set:    MVC     .S2     B5,ISTP
            BNOP    .S2     B3,5
    g:      MVKL    .S2     f,B5
            MVKH    .S2     f,B5
            MVC     .S2     B5,ISTP
            BNOP    .S2     B3,5
            .align  8
    word:   .word   0, tbl
    h4:     BNOP    .S2     B3,5
            .align  1024
    tbl:    MVKL    .S2     f,B0
            MVKH    .S2     f,B0
            B       .S2     B0
            NOP     5
            NOP
            NOP
            NOP
            NOP
            .loop   3
            B       .S2     B3
            NOP     5
            NOP
            NOP
            NOP
            NOP
            NOP
            NOP
            .endloop
            MVKL    .S2     h4,B0
            MVKH    .S2     h4,B0
            B       .S2     B0
            NOP     5
            NOP
            NOP
            NOP
            NOP
            .loop   10
            B       .S2     B3
            NOP     5
            NOP
            NOP
            NOP
            NOP
            NOP
            NOP
            .endloop
    v15:    MVKL    .S2     v15,B0          ; vector 15 branches to itself
            MVKH    .S2     v15,B0
            B       .S2     B0
            NOP     5
            NOP
            NOP
            NOP
            NOP
    after:  .word   f, g                    ; data behind the table: no code runs on into it"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x04881C29, 0x00900FD8, 0x04800068, 0x9007A123, 0x92A42266, 0x82A42266, 0x00006000, 0x029403A2,
    0x008CA362, 0x0288002A, 0x0280006A, 0x029403A2, 0x008CA362, 0x00000000, 0x00000000, 0x00001400,
    0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0008002A, 0x0000006A, 0x00000362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x0008202A, 0x0000006A, 0x00000362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x000AF02A, 0x0000006A, 0x00000362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00001000, 0x00001024, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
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
