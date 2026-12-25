#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A landing is taken as passed with its latch set on every run (c_land_sure) only where every way
to it sets that latch. Two ways the planner got that wrong, in nests of branches around calls:

sure (0x1000): MVK 0,A4 sets g's argument at the call's window end; after g returns, CMPEQ 0,A4,A0
reads g's result. The look-back before the stretch at [A0] BNOP crossed the call's landing (ADDKPC,
which carries the call: c6000.sinc Land kind 2) and took A4 as 0, so the BNOP was "always taken": its
window end at 0x1044 became an unconditional jump and the call to h, its return point 0x104c and the
code after it left the function. The callee runs between a call's landing and its return point
(SPRAB89B 3.1.1); A4 is its result and caller-save (SPRAB89B 3.2). sure2 (0x1074) is the same with
MV A10,A4 for the argument: it was right before.

nest (0x10e8): [A0] B N_L2 and [!A1] BNOP N_L3,3 are in flight together; on A0 with A1 set the BNOP
is not taken and the run leaves the compared stretch at N_L2 (0x1120) with nothing in flight, then
falls onto the BNOP's landing at 0x1124 with its latch clear. That run was not counted there, so the
landing was "always set": 0x1124 became an unconditional jump to N_L3 and the call to g2 (window end
0x1128, return point 0x112c) and the code after it left the function. A branch whose predicate is
false does nothing (SPRUFE8B 3.6).

Expect: every instruction of sure, sure2 and nest in its function; 0x1044 and 0x1124 conditional
jumps; calls from sure to g and h and from nest to g1, g2 and g3. Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, .text linked at 0x1000 with
--unused_section_elimination=off), no firmware bytes. C6000LatchSureReachTest.java declares the
functions with "prepare". Source:

    ; Cycle comments: E1 of each execute packet; a branch issued at c lands at c+6 (SPRUFE8B 4.2.6);
    ; BNOP x,n and ADDKPC l,B3,n take 1+n cycles, cut short when a branch lands (SPRUFE8B 4.4.2).
                .global sure, sure2, nest, g, h, g1, g2, g3
                .sect ".text"
                .nocmp

    ; "sure": A4 is set to 0 as g's argument, g returns its own A4. After the call, CMPEQ 0,A4,A0 is
    ; not known; [A0] BNOP S_OUT2 and [!A0] B h are an if/else: the BNOP's window end is conditional, the
    ; call to h certain where reached, and R2 is reached (on A0 = 0).
    sure:       STW     .D2T2   B3,*B15--[8]
                CMPEQ   .L1     0,A4,A0             ; c0
          [ A0] B       .S1     S_OUT                 ; c1
         [!A0]  B       .S1     g                   ; c2: call g, returns to R1
                MVK     .S1     8,A6                ; c3
                MVK     .S2     0,B6                ; c4
                STW     .D2T1   A4,*+B15[3]         ; c5
                MVK     .S1     0,A4                ; c6: window end of [A0] B S_OUT; g's argument
                ADDKPC  .S2     R1,B3,0             ; c7: window end of the call
    R1:         STW     .D2T1   A4,*+B15[4]
                CMPEQ   .L1     0,A4,A0
                LDW     .D2T1   *+B15[3],A4
                LDW     .D2T2   *+B15[4],B4
          [ A0] BNOP    .S1     S_OUT2,1              ; d0, d1
         [!A0]  B       .S1     h                   ; d2: call h, returns to R2
                SHL     .S2X    A4,2,B5             ; d3
                MVK     .S1     0x1b00,A4           ; d4
                OR      .L1X    0,B5,A6             ; d5: window end of the BNOP
                ADDKPC  .S2     R2,B3,1             ; d6, d7: window end of the call
    R2:         STW     .D2T1   A4,*+B15[5]         ; d8
                MVK     .S1     2,A4
                STW     .D2T1   A4,*+B15[6]
                B       .S1     S_OUT
                NOP     5
    S_OUT2:       MVK     .S1     1,A4
    S_OUT:        LDW     .D2T2   *++B15[8],B3
                NOP     4
                B       .S2     B3
                NOP     5

    ; Control for "sure": A4 is not a constant before the call to g (MV A10,A4 instead of MVK 0,A4).
    sure2:      STW     .D2T2   B3,*B15--[8]
                CMPEQ   .L1     0,A4,A0
          [ A0] B       .S1     S2_OUT
         [!A0]  B       .S1     g
                MVK     .S1     8,A6
                MVK     .S2     0,B6
                STW     .D2T1   A4,*+B15[3]
                MV      .L1     A10,A4
                ADDKPC  .S2     R1_2,B3,0
    R1_2:       STW     .D2T1   A4,*+B15[4]
                CMPEQ   .L1     0,A4,A0
                LDW     .D2T1   *+B15[3],A4
                LDW     .D2T2   *+B15[4],B4
          [ A0] BNOP    .S1     S2_OUT2,1
         [!A0]  B       .S1     h
                SHL     .S2X    A4,2,B5
                MVK     .S1     0x1b00,A4
                OR      .L1X    0,B5,A6
                ADDKPC  .S2     R2_2,B3,1
    R2_2:       STW     .D2T1   A4,*+B15[5]
                MVK     .S1     2,A4
                STW     .D2T1   A4,*+B15[6]
                B       .S1     S2_OUT
                NOP     5
    S2_OUT2:     MVK     .S1     1,A4
    S2_OUT:      LDW     .D2T2   *++B15[8],B3
                NOP     4
                B       .S2     B3
                NOP     5

    ; "nest": three calls in nested windows. A0 = 0: g1 (returns to N_R1, then N_L4). A0 != 0, A1 = (A0 == 2):
    ; g2 (returns to N_R2, then N_L5); otherwise [!A1] BNOP lands at N_L3 and g3 returns to N_R3.
    nest:       STW     .D2T2   B3,*B15--[8]
                LDW     .D1T1   *A4,A0
                NOP     4
                MVK     .L2     10,B4
                MV      .L1     A15,A4
          [ A0] B       .S1     N_L2                ; u
    ||    [ A0] ADD     .L2     12,B15,B5
    ||          CMPEQ   .L1     2,A0,A1
         [!A0]  MVK     .L1     1,A1                ; u+1
    ||   [!A0]  B       .S1     g1                  ;      call g1, returns to N_R1
         [!A1]  BNOP    .S1     N_L3,3              ; u+2..u+5
                ADDKPC  .S2     N_R1,B3,0           ; u+6 (A0 = 0): window end of the call to g1
    N_R1:       BNOP    .S1     N_L4,5
    ||          MV      .L1     A4,A0
    N_L2: [ A1] B       .S1     g2                  ; u+6: call g2, returns to N_R2
         [!A1]  B       .S1     g3                  ; u+7: window end of the BNOP; call g3, returns to N_R3
                ADDKPC  .S2     N_R2,B3,3           ; u+8..u+11: window end of the call to g2
    N_R2:       B       .S2     N_L5                ; s
    ||          MV      .L1     A4,A0
    ||          MVK     .S1     188,A3
         [!A0]  B       .S2     N_OUT               ; s+1
    ||          SUB     .L1     A11,A3,A7
                MV      .L1     A10,A5              ; s+2
                ADD     .L1     8,A13,A10           ; s+3
                MVK     .S2     50,B4               ; s+4
                EXTU    .S2     B12,16,16,B6        ; s+5: window end of B N_L5
    N_L3:       ADDKPC  .S2     N_R3,B3,3           ; u+8..u+11 (A1 = 0)
                MV      .L1X    B5,A6               ; u+12: window end of the call to g3
    N_R3:       MV      .L1     A4,A0
                NOP     1
    N_L4: [!A0] B       .S2     N_OUT               ; l
    ||          MVK     .S1     188,A3
    ||          MV      .D1     A10,A5
    ||          MV      .L1     A10,A8
                ADD     .L1     8,A13,A10           ; l+1
    ||          EXTU    .S2     B12,16,16,B6
    ||          SUB     .S1     A11,A3,A7
                MVK     .L1     -1,A3               ; l+2
                MV      .L1     A0,A15              ; l+3
                MVK     .S2     50,B4               ; l+4
    N_L5: [ A0] MVK     .S1     0xbc,A4             ; l+5
                ADD     .L1     A4,A7,A4
    ||          MV      .S1X    B4,A6
                STW     .D2T1   A4,*+B15[2]
    N_OUT:      LDW     .D2T2   *++B15[8],B3
                NOP     4
                B       .S2     B3
                NOP     5

    g:          LDW     .D1T1   *A10,A4
                NOP     4
                B       .S2     B3
                NOP     5
    h:          LDW     .D1T1   *A11,A4
                NOP     4
                B       .S2     B3
                NOP     5
    g1:         LDW     .D1T1   *A12,A4
                NOP     4
                B       .S2     B3
                NOP     5
    g2:         LDW     .D1T1   *A13,A4
                NOP     4
                B       .S2     B3
                NOP     5
    g3:         LDW     .D1T1   *A14,A4
                NOP     4
                B       .S2     B3
                NOP     5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01BD14F6, 0x00100A58, 0xC0000C90, 0xD0003510, 0x03000428, 0x0300002A, 0x023C62F4, 0x02000028,
    0x01810162, 0x023C82F4, 0x00100A58, 0x023C62E4, 0x023C82E6, 0xC0102120, 0xD0003310, 0x02905CA2,
    0x020D8028, 0x03141FD8, 0x01832162, 0x023CA2F4, 0x02000128, 0x023CC2F4, 0x00000490, 0x00008000,
    0x020000A8, 0x01BD12E6, 0x00006000, 0x000C0362, 0x00008000, 0x01BD14F6, 0x00100A58, 0xC0000F10,
    0xD0002510, 0x03000428, 0x0300002A, 0x023C62F4, 0x02280FD8, 0x01860162, 0x023C82F4, 0x00100A58,
    0x023C62E4, 0x023C82E6, 0xC00D2120, 0xD0002310, 0x02905CA2, 0x020D8028, 0x03141FD8, 0x01882162,
    0x023CA2F4, 0x02000128, 0x023CC2F4, 0x00000310, 0x00008000, 0x020000A8, 0x01BD12E6, 0x00006000,
    0x000C0362, 0x00008000, 0x01BD14F6, 0x00100264, 0x00006000, 0x0228A35A, 0x023C0FD8, 0xC0000811,
    0xC2BD805B, 0x00804A58, 0xD084A359, 0xD0001910, 0x90146120, 0x01860162, 0x0018A121, 0x00100FD8,
    0x80001710, 0x90001910, 0x01836162, 0x00000D13, 0x00100FD9, 0x01805E28, 0xD0000F13, 0x038D60F8,
    0x02A80FD8, 0x05350058, 0x0200192A, 0x0332100A, 0x01866162, 0x03141FD8, 0x00100FD8, 0x00000000,
    0xD0000713, 0x01805E29, 0x02A808F1, 0x04280FD8, 0x05350059, 0x0332100B, 0x038D65E0, 0x01FCA358,
    0x07800FD8, 0x0200192A, 0xC2005E28, 0x021C8079, 0x031016A0, 0x023C42F4, 0x01BD12E6, 0x00006000,
    0x000C0362, 0x00008000, 0x02280264, 0x00006000, 0x000C0362, 0x00008000, 0x022C0264, 0x00006000,
    0x000C0362, 0x00008000, 0x02300264, 0x00006000, 0x000C0362, 0x00008000, 0x02340264, 0x00006000,
    0x000C0362, 0x00008000, 0x02380264, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000,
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
