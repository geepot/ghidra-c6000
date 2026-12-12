#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A return whose five delay slots end where the next function begins. Usage: IMAGE [be].

Hand-written assembly (asm6x 8.5.0 -mv6740, linked with .text at 0x1000), no firmware bytes; the
fetch packet at 0x1020 is written word by word, as asm6x encodes its instructions, so that its
layout is the one under test. C6000ReturnWindowEntryTest.java prepare declares reg and makes cb, whose
address reg passes on, an external entry point with no function.

  reg  1000  saves A11 and B11:B10, passes cb, CALLP use ; then, in one fetch packet:
       1020  MV B11,B3 ; NOP 1
       1024  BNOP B3,0 || LDDW (p-bit on the BNOP's halfword)
       1028  LDW ; 102a NOP 1 ; 102c NOP 3 (32-bit)
             -> the return's window is LDW, NOP 1, NOP 3: five cycles (SPRUFE8B 3.4), so it lands at
  cb   1030  a function of its own, entered through the pointer, mid-packet.

WORDS are the linked image's 32-bit words, which the toolchain stores in either byte order with the
same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Source:

    ; A function whose return's five delay slots end exactly where the next function begins.
            .global reg, cb, use
            .sect ".text"
    ; reg: saves A11 and B11:B10, passes cb's address to use, and restores them in its return's window.
    reg:    STW     .D2T1   A11,*B15--[2]
            STDW    .D2T2   B11:B10,*B15--[1]
            MV      .S2     B3,B11
            MVKL    .S1     cb,A4
            MVKH    .S1     cb,A4
            CALLP   .S2     use,B3
            .align  32
    ; One fetch packet, written word by word for its layout (asm6x would lay it out otherwise). Halfwords
    ; as asm6x encodes these instructions; the low half of a compact word issues first.
    ;   w0  MV B11,B3 ; NOP 1                  compact
    ;   w1  BNOP B3,0 || LDDW *++B15[1],B11:B10 compact, p-bit on the BNOP
    ;   w2  LDW *++B15[2],A11 ; NOP 1           compact
    ;   w3  NOP 3                               32-bit
    ; return window: LDW, NOP 1, NOP 3 = five cycles, so the return lands at cb (w4).
    ;   w4  cb: STW A11,*B15--[2] ; STDW B11:B10,*B15--[1]   compact
    ;   w5  MVK 7,A4 ; LDDW *++B15[1],B11:B10                 compact
    ;   w6  LDW *++B15[2],A11 ; BNOP B3,5                     compact
    ;   w7  header: layout 1110111 (w0-w2, w4-w6 compact), expansion 0, p-bits: halfword 2
            .word   00c6e658fh
            .word   0d57701efh
            .word   00c6e65f7h
            .word   000004000h
    cb:     .word   0957725f7h
            .word   0d577e212h
            .word   0a1ef65f7h
            .word   0eee00004h
    use:    RETNOP  .S2     B3,5"""

from pathlib import Path
import struct
import sys

WORDS = {
    0x000: [
        0x05BC54F4, 0x053C35C6, 0x058C06A2, 0x02081828, 0x02000068, 0x10000812, 0x00000000,
        0x00000000, 0x0C6E658F, 0xD57701EF, 0x0C6E65F7, 0x00004000, 0x957725F7, 0xD577E212,
        0xA1EF65F7, 0xEEE00004, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000,
    ],
}


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x60)
    for offset, words in WORDS.items():
        for index, word in enumerate(words):
            struct.pack_into(endian + "I", image, offset + 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
