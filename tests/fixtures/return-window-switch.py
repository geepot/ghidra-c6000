#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch case's return whose five delay slots end where the next function begins, and a branch into
its last slot from another case. Usage: IMAGE [be].

Hand-written assembly (asm6x 8.5.0 -mv6740, linked with .text at 0x1000 and .switch at 0x1400), no
firmware bytes; the fetch packet at 0x1080 is written word by word, as asm6x encodes its
instructions, so that its layout is the one under test. C6000ReturnWindowSwitchTest.java prepare
declares reg only; cb's address is only a word of data.

  reg   1000  saves A11 and B11:B10, CALLP use, guard CMPLTU 1,A4 ; LDW tab[A4]
        102c  [!A0] BNOP A3,5 through tab (1400): case 0 tail, case 1 r_c1
  dflt  1030  restores, returns -1
  r_c1  1044  CMPEQ 0,A6,A0 ; [A0] B land ; MV B11,B3 || LDDW ; LDW ; [A0] B B3 ; NOP 2
              -> if A0, lands at land (6 cycles), and the return lands 3 cycles later, as land's NOP 3
              ends; else 1060 BNOP B3,5
  tail  1080  case 0, in one fetch packet:
              MV B11,B3 ; NOP 1 | BNOP B3,0 || LDDW (p-bit on the BNOP's halfword)
              | LDW ; NOP 1 | land 108c: NOP 3 (32-bit)
              -> the return's window is LDW, NOP 1, NOP 3: five cycles (SPRUFE8B 3.4), so it lands at
  cb    1090  a function of its own, mid-packet, whose address is the data word at 140c.

Neither way into land falls through to cb: both returns land as its NOP 3 ends.

WORDS are the linked image's 32-bit words, which the toolchain stores in either byte order with the
same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Source:

    ; A switch case that restores registers in its return's window, whose five delay slots end where the
    ; next function begins; that function's address is only a word of data.
            .global reg, cb, use, land
            .sect ".text"
    ; reg: saves A11 and B11:B10, calls use, then dispatches on A4 through tab: index past 1 returns at
    ; dflt, case 1 at r_c1, case 0 at tail; tail and its NOP 3 are reached only from the dispatch and r_c1.
    reg:    STW     .D2T1   A11,*B15--[2]
            STDW    .D2T2   B11:B10,*B15--[1]
            MV      .S2     B3,B11
            CALLP   .S2     use,B3
            CMPGTU  .L1     A4,1,A0         ; guard: index past 1
            MVKL    .S1     tab,A5
            MVKH    .S1     tab,A5
            NOP     1
            LDW     .D1T1   *A5[A4],A3
            NOP     2
            NOP     2
      [!A0] BNOP    .S2X    A3,5
    dflt:   MV      .S2     B11,B3
            MVK     .L1     -1,A4
            LDDW    .D2T2   *++B15[1],B11:B10
            LDW     .D2T1   *++B15[2],A11
            RETNOP  .S2     B3,5
    ; r_c1 (case 1): if A6 is 0, branches to tail's NOP 3 and issues its return three cycles later, so
    ; the return lands just as that NOP 3 ends; otherwise it returns here.
    r_c1:   CMPEQ   .L1     0,A6,A0
      [A0]  B       .S1     land            ; lands 6 cycles on, at tail's NOP 3
            MV      .S2     B11,B3
    ||      LDDW    .D2T2   *++B15[1],B11:B10
            LDW     .D2T1   *++B15[2],A11
      [A0]  B       .S2     B3              ; lands as tail's NOP 3 ends
            NOP     2
            BNOP    .S2     B3,5
            .align  32
    ; tail (case 0): one fetch packet, written word by word for its layout (asm6x would lay it out
    ; otherwise). Halfwords as asm6x encodes these instructions; the low half of a compact word issues
    ; first.
    ;   w0  MV B11,B3 ; NOP 1                  compact
    ;   w1  BNOP B3,0 || LDDW *++B15[1],B11:B10 compact, p-bit on the BNOP
    ;   w2  LDW *++B15[2],A11 ; NOP 1           compact
    ;   w3  NOP 3                               32-bit
    ; return window: LDW, NOP 1, NOP 3 = five cycles, so the return lands at cb (w4).
    ;   w4  cb: STW A11,*B15--[2] ; STDW B11:B10,*B15--[1]   compact
    ;   w5  MVK 7,A4 ; LDDW *++B15[1],B11:B10                 compact
    ;   w6  LDW *++B15[2],A11 ; BNOP B3,5                     compact
    ;   w7  header: layout 1110111 (w0-w2, w4-w6 compact), expansion 0, p-bits: halfword 2
    tail:   .word   00c6e658fh
            .word   0d57701efh
            .word   00c6e65f7h
    land:   .word   000004000h
    cb:     .word   0957725f7h
            .word   0d577e212h
            .word   0a1ef65f7h
            .word   0eee00004h
    use:    RETNOP  .S2     B3,5

            .sect ".switch"
    tab:    .word   tail, r_c1
            .word   0
    cbs:    .word   cb                      ; cb's address, as data only"""

from pathlib import Path
import struct
import sys

WORDS = {
    0x000: [
        0x05BC54F4, 0x053C35C6, 0x058C06A2, 0x10001412, 0x00102BD8, 0x028A0028, 0x02800068,
        0x00000000, 0x01948A64, 0x00002000, 0x00002000, 0xD08CB362, 0x01AC06A2, 0x027CA358,
        0x053C33E6, 0x05BC52E4, 0x008CA362, 0x00180A58, 0xC0000990, 0x01AC06A3, 0x053C33E6,
        0x05BC52E4, 0xC00C0362, 0x00002000, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x0C6E658F, 0xD57701EF, 0x0C6E65F7,
        0x00004000, 0x957725F7, 0xD577E212, 0xA1EF65F7, 0xEEE00004, 0x008CA362, 0x00000000,
    ],
    0x400: [0x00001080, 0x00001044, 0x00000000, 0x00001090],
}


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x410)
    for offset, words in WORDS.items():
        for index, word in enumerate(words):
            struct.pack_into(endian + "I", image, offset + 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
