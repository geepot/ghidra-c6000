#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""return-window-switch behind a predicated BNOP with a load in parallel. Usage: IMAGE [be].

Hand-written assembly (asm6x 8.5.0 -mv6740, linked with the command file below), no firmware bytes;
the packets at 0x1020 and 0x10a0 are written with their compact words and headers as words, as asm6x
encodes these instructions, so that their layout is the one under test.
C6000ReturnWindowSwitchTest.java prepare (argument "hole") declares reg and makes cb an external
entry point with no function; cb's address is only a word of data.

  reg   1000  saves A11 and B11:B10
        1020  NOP 2 ; [!A0] BNOP go,5 (compact) || [A0] LDW *+A12[1],A3
        1028  not taken: MV A13,A4 || MV A10,A7 || B use (compact, compact, 32-bit) ; LDW ;
              ADDKPC go,B3,3 (a call)
  go    1040  CALLP use, guard CMPLTU 1,A4 ; LDW tab[A4]
        1060  [!A0] BNOP A3,5 through tab (1400): case 0 tail, case 1 r_c1
  dflt  1064  restores, returns -1
  r_c1  1078  CMPEQ 0,A6,A0 ; [A0] B land ; MV B11,B3 || LDDW ; LDW ; [A0] B B3 ; NOP 2
              -> if A0, lands at land (6 cycles), and the return lands 3 cycles later, as land's NOP 3
              ends; else 1094 BNOP B3,5
  tail  10a0  case 0, in one fetch packet:
              MV B11,B3 ; NOP 1 | BNOP B3,0 || LDDW (p-bit on the BNOP's halfword)
              | LDW ; NOP 1 | land 10ac: NOP 3 (32-bit)
              -> the return's window is LDW, NOP 1, NOP 3: five cycles (SPRUFE8B 3.4), so it lands at
  cb    10b0  a function of its own, mid-packet, whose address is the data word at 140c.

WORDS are the linked image's 32-bit words, which the toolchain stores in either byte order with the
same values (a compact word's first slot is its 16 LSBs, SPRUFE8B 3.10.2.3), so they need no
reordering for big endian. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400  SW: o=0x1400 l=0x100 }
    SECTIONS { .text > CODE  .switch > SW }

Source:

    ; A switch case that restores registers in its return's window, whose five delay slots end where the
    ; next function begins; that function's address is only a word of data.
            .global reg, cb, use, land, go
            .sect ".text"
    ; reg: saves A11 and B11:B10, calls use, then dispatches on A4 through tab: index past 1 returns at
    ; dflt, case 1 at r_c1, case 0 at tail; tail and its NOP 3 are reached only from the dispatch and r_c1.
    reg:    STW     .D2T1   A11,*B15--[2]
            STDW    .D2T2   B11:B10,*B15--[1]
            MV      .S2     B3,B11
            .align  32
    ; The not-taken path of a predicated BNOP with a load in parallel: one fetch packet, compact words
    ; and the header written as words (asm6x would lay it out otherwise), 32-bit instructions as asm6x
    ; encodes them. The low half of a compact word issues first.
    ;   w0  NOP 2 ; [!A0] BNOP go,5           compact (Sbs7: N3 5, 16 halfwords from the packet), p-bit on the BNOP
    ;   w1  [A0] LDW *+A12[1],A3                in parallel with the BNOP
    ;   w2  MV A13,A4 ; MV A10,A7               compact, p-bits on both: one execute packet with w3
    ;   w3  B use
    ;   w4  LDW *+A3[A9],B4
    ;   w5  ADDKPC go,B3,3                      with w3, a call returning to go
    ;   w6  NOP
    ;   w7  header: layout 0000101 (w0, w2 compact), BR (compact branches), p-bits: halfwords 1, 4, 5
            .align  32
            .word   0a43a2c6eh
      [A0]  LDW     .D1T1   *+A12[1],A3
            .word   0e50e8686h
            B       .S2     use
            LDW     .D1T2   *+A3[A9],B4
            ADDKPC  .S2     go,B3,3
            NOP
            .word   0e0a08032h
    go:     CALLP   .S2     use,B3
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
        0x05BC54F4, 0x053C35C6, 0x058C06A2, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0xA43A2C6E, 0xC1B02264, 0xE50E8686, 0x00001412, 0x020D2A66, 0x01886162,
        0x00000000, 0xE0A08032, 0x10001012, 0x00102BD8, 0x028A0028, 0x02800068, 0x00000000,
        0x01948A64, 0x00002000, 0x00002000, 0xD08CB362, 0x01AC06A2, 0x027CA358, 0x053C33E6,
        0x05BC52E4, 0x008CA362, 0x00180A58, 0xC0000990, 0x01AC06A3, 0x053C33E6, 0x05BC52E4,
        0xC00C0362, 0x00002000, 0x008CA362, 0x00000000, 0x00000000, 0x0C6E658F, 0xD57701EF,
        0x0C6E65F7, 0x00004000, 0x957725F7, 0xD577E212, 0xA1EF65F7, 0xEEE00004, 0x008CA362,
        0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    ],
    0x400: [0x000010A0, 0x00001078, 0x00000000, 0x000010B0],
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
