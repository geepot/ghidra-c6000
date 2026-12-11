#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A branch latched behind another whose link ADDKPC writes in its last delay slot is a call, also
when its target is code of the caller's body that saves the link first: the code behind its landing
runs when the callee returns. Usage: IMAGE [be].

f's [!B0] B to g issues at cycle 0 and its [B0] B to h at cycle 1, in g's window (SPRUFE8B 4.2.6,
p. 594 and Table 4-11: five delay slots between a branch and its target code; B p. 151). ADDKPC
writes ret to B3 at cycle 6, the fifth delay slot of the branch to h (SPRUFE8B 4.2.1, p. 588:
single-cycle instructions complete in E1), so h returns to ret: with b == 2, f runs h and then ret.
h is no function of its own and nearer to the branch than g, so it reads as f's own code. It saves
its link in A11, a register a call preserves (SPRAB89B 3.2), and on [B0] jumps to hj with BNOP and
calls k with a B in that BNOP's last delay slot: the jump lands first, ADDKPC at hj sets the link to
back, and the call lands in front of back, so k returns there (the jump-and-call pair cl6x emits;
SPRUFE8B 4.2.6; BNOP p. 165; ADDKPC p. 113). h then gets B3 back from A11 and returns through it.
C6000 Nested Branch Lifting latches f's two branches; the landing of the branch to h must be a call,
which falls through to ret, and f's body and C must hold ret.

Control, known-good as a jump: f2 is f with hj2's ADDKPC one NOP cycle short, so the link it sets is
the instruction before the one k2's call lands in front of; h2 is then not shown to come back through
its link, and f2's branch to h2 stays a jump.

f3 is f with h3 calling k3 with CALLP first (SPRUFE8B 3.12 CALLP) and then jumping out on [A0] with
[A0] MVK 0,B0 in the jump's execute packet, so the [B0] pair in its window never goes with it. The
callee may change any predicate register, but A0 and B0 are written after the call returns, so the
walk can still show that; f3's landing must be a call, which falls through to ret3.

f4 is f3 with the jump out on [A0] ended before the pair, and a [!B0] B to hout4 between h4's BNOP and
its call: on [B0] the pair goes and that branch does not, on [!B0] only that branch goes. f4's
landing must be a call, which falls through to ret4.

Control, known-good as a jump: f5 is f4 with MVK 1,B0 beside h5's [!B0] B, so B0 is rewritten between
the BNOP and the call: the call goes even where the jump does not, with no link set for it, and h5 is
not shown to come back through its link.

f6 is f4 with h6's [!B0] B going to a return, and the epilogue in its delay slots: B3 back from A11,
A11 reloaded. Where the BNOP does not go, B0 is zero and that branch surely does: nothing runs on past
its window, where the link is gone. f6's landing must be a call, which falls through to ret6.

Control, known-good as a jump: f7 is f6 with no call in h7 and MVK 1,B0 between its BNOP and its
[!B0] B: that branch is shown not to go with the BNOP, but it never goes, so h7 runs on past its
window into hj7 with its link gone, and is not shown to come back through it.

f8 is f6 with h8 returning on [B0] from inside its BNOP's window: B3 is back from A11 a packet before
[B0] B B3 issues, so that return goes to the link h8 was entered with, while the code at hz8 runs in
its delay slots. f8's landing must be a call, which falls through to ret8. Control, known-good as a
jump: f9 is f8 with the return issued in the same packet as the copy back, so it reads B3 as the
call left it; and f10 is f8 with the copy back on [!B0], which does not run where the return goes.

f11 is f8 with A11 reloaded on [B0] beside the return, and the [!B0] B's window giving B3 back from
A11 and reloading A11 on its own: where that branch goes, the [B0] reload does not run, so A11 still
holds the link when it is copied back. f11's landing must be a call, which falls through to ret11.

f12 is f11 with an unpredicated BNOP B3 return in the [!B0] B's window, after B3 is given back: where
that branch goes, the return goes too, from the code at hret12, which runs in its delay slots. f12's
landing must be a call, which falls through to ret12. Control, known-good as a jump: f13's h13 jumps
on [B0], gives B3 back on [B0] only, and returns unpredicated in that jump's window; where the jump
does not go, the return goes through B3 as k13's call left it.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file below
and --unused_section_elimination=off), no firmware bytes. The shape is the one a compiled firmware image
has, with its restores of saved registers replaced by ADDs. C6000LatchedCallLinkTest.java prepare
makes f, g and k, and the same of each copy (f2 to f13), functions with no name (SourceType.DEFAULT),
and leaves h to h13 none.

WORDS are the linked image's 32-bit words from 0x1000 (no compact packets), the same values in either
byte order. Linker command file:

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x900 }
    SECTIONS { .text > CODE }

Source:

            .global f, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13
            .sect ".text"
            .nocmp
    f:      MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g
      [ B0] B       .S1     h
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret,B3,0
    ret:    ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h:      MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CMPEQ   .L2     3,B5,B0
      [ B0] BNOP    .S1     hj,4
      [ B0] B       .S1     k
            ADDK    .S1     0x40,A4
            B       .S1     hout
            NOP             5
    hj:     ADDKPC  .S2     back,B3,4
    back:   ADDK    .S1     0x20,A4
    hout:   MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k:      ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g:      ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f2:      MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g2
      [ B0] B       .S1     h2
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret2,B3,0
    ret2:    ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h2:      MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CMPEQ   .L2     3,B5,B0
      [ B0] BNOP    .S1     hj2,4
      [ B0] B       .S1     k2
            ADDK    .S1     0x40,A4
            B       .S1     hout2
            NOP             5
    hj2:     ADDKPC  .S2     back2,B3,3
    back2:   ADDK    .S1     0x20,A4
    hout2:   MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k2:      ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g2:      ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f3:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g3
      [ B0] B       .S1     h3
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret3,B3,0
    ret3:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h3:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k3,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hout3
    ||[ A0] MVK     .S2     0,B0
      [ B0] BNOP    .S1     hj3,4
      [ B0] B       .S1     k3
            ADDK    .S1     0x40,A4
            B       .S1     hout3
            NOP             5
    hj3:    ADDKPC  .S2     back3,B3,4
    back3:  ADDK    .S1     0x20,A4
    hout3:  MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k3:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g3:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f4:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g4
      [ B0] B       .S1     h4
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret4,B3,0
    ret4:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h4:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k4,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hout4
    ||[ A0] MVK     .S2     0,B0
            NOP             5
      [ B0] BNOP    .S1     hj4,3
      [!B0] B       .S1     hout4
      [ B0] B       .S1     k4
            ADDK    .S1     0x40,A4
            NOP             3
    hj4:    ADDKPC  .S2     back4,B3,4
    back4:  ADDK    .S1     0x20,A4
    hout4:  MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k4:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g4:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f5:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g5
      [ B0] B       .S1     h5
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret5,B3,0
    ret5:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h5:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k5,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hout5
    ||[ A0] MVK     .S2     0,B0
            NOP             5
      [ B0] BNOP    .S1     hj5,3
      [!B0] B       .S1     hout5
    ||      MVK     .L2     1,B0
      [ B0] B       .S1     k5
            ADDK    .S1     0x40,A4
            NOP             3
    hj5:    ADDKPC  .S2     back5,B3,4
    back5:  ADDK    .S1     0x20,A4
    hout5:  MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k5:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g5:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f6:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g6
      [ B0] B       .S1     h6
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret6,B3,0
    ret6:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h6:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k6,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hout6
    ||[ A0] MVK     .S2     0,B0
            NOP             5
      [ B0] BNOP    .S1     hj6,3
      [!B0] B       .S1     hret6
      [ B0] B       .S1     k6
            MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             2
    hj6:    ADDKPC  .S2     back6,B3,4
    back6:  ADDK    .S1     0x20,A4
    hout6:  MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    hret6:  B       .S2     B3
            NOP             5
    k6:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g6:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f7:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g7
      [ B0] B       .S1     h7
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret7,B3,0
    ret7:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h7:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k7,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hout7
    ||[ A0] MVK     .S2     0,B0
            NOP             5
      [ B0] BNOP    .S1     hj7,3
            MVK     .L2     1,B0
      [!B0] B       .S1     hret7
            MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             3
    hj7:    ADDKPC  .S2     back7,B3,4
    back7:  ADDK    .S1     0x20,A4
    hout7:  MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    hret7:  B       .S2     B3
            NOP             5
    k7:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g7:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f8:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g8
      [ B0] B       .S1     h8
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret8,B3,0
    ret8:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h8:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k8,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hother8
    ||[ A0] MVK     .S2     0,B0
            NOP             5
      [ B0] BNOP    .S1     hz8,3
      [!B0] B       .S1     hother8
    ||[ B0] MV      .L2X    A11,B3
      [ B0] B       .S2     B3
            NOP             4
    hz8:    LDW     .D2T1   *++B15[2],A11
            NOP             4
    hother8: MV     .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k8:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g8:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f9:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g9
      [ B0] B       .S1     h9
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret9,B3,0
    ret9:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h9:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k9,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hother9
    ||[ A0] MVK     .S2     0,B0
            NOP             5
      [ B0] BNOP    .S1     hz9,3
      [!B0] B       .S1     hother9
      [ B0] B       .S2     B3
    ||[ B0] MV      .L2X    A11,B3
            NOP             4
    hz9:    LDW     .D2T1   *++B15[2],A11
            NOP             4
    hother9: MV     .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k9:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g9:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f10:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g10
      [ B0] B       .S1     h10
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret10,B3,0
    ret10:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h10:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k10,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hother10
    ||[ A0] MVK     .S2     0,B0
            NOP             5
      [ B0] BNOP    .S1     hz10,3
      [!B0] B       .S1     hother10
    ||[!B0] MV      .L2X    A11,B3
      [ B0] B       .S2     B3
            NOP             4
    hz10:    LDW     .D2T1   *++B15[2],A11
            NOP             4
    hother10: MV     .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k10:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g10:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f11:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g11
      [ B0] B       .S1     h11
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret11,B3,0
    ret11:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h11:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k11,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hother11
    ||[ A0] MVK     .S2     0,B0
            NOP             5
      [ B0] BNOP    .S1     hz11,3
      [!B0] B       .S1     hret11
    ||[ B0] MV      .L2X    A11,B3
      [ B0] B       .S2     B3
    ||[ B0] LDW     .D2T1   *++B15[2],A11
            MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             2
    hz11:   NOP             5
    hret11: B       .S2     B3
            NOP             5
    hother11: MV    .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k11:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g11:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f12:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g12
      [ B0] B       .S1     h12
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret12,B3,0
    ret12:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h12:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k12,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hother12
    ||[ A0] MVK     .S2     0,B0
            NOP             5
      [ B0] BNOP    .S1     hz12,3
      [!B0] B       .S1     hret12
    ||[ B0] MV      .L2X    A11,B3
      [ B0] B       .S2     B3
    ||[ B0] LDW     .D2T1   *++B15[2],A11
            MV      .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            BNOP    .S2     B3,1
    hz12:   NOP             5
    hret12: NOP             5
            B       .S2     B3
            NOP             5
    hother12: MV    .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k12:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g12:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5
            .align  32
    f13:     MV      .L2     B3,B13
            CMPEQ   .L2     2,B4,B0
      [!B0] OR      .L2     0,B13,B3
    ||[!B0] B       .S1     g13
      [ B0] B       .S1     h13
      [!B0] ADD     .L1     1,A4,A4
      [!B0] ADD     .L1     2,A4,A4
      [!B0] ADD     .L1     3,A4,A4
      [!B0] ADD     .S1     4,A4,A4
            ADDKPC  .S2     ret13,B3,0
    ret13:   ADDK    .S1     0x55,A4
            MV      .L2     B13,B3
            B       .S2     B3
            NOP             5
    h13:     MV      .L1X    B3,A11
    ||      STW     .D2T1   A11,*B15--[2]
            CALLP   .S2     k13,B3
            CMPLT   .L1     3,B5,A0
            CMPEQ   .L2     3,B5,B0
      [ A0] B       .S1     hother13
    ||[ A0] MVK     .S2     0,B0
            NOP             5
      [ B0] B       .S1     hz13
      [ B0] MV      .L2X    A11,B3
            B       .S2     B3
            NOP             3
    hz13:   NOP             5
            B       .S2     B3
            NOP             5
    hother13: MV    .L2X    A11,B3
            LDW     .D2T1   *++B15[2],A11
            NOP             4
            B       .S2     B3
            NOP             5
    k13:     ADDK    .S1     1,A4
            B       .S2     B3
            NOP             5
    g13:     ADDK    .S1     0x10,A4
            B       .S2     B3
            NOP             5"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001010, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x00146A5A, 0x20068120, 0x20000690, 0x02002050, 0x00000410, 0x00008000, 0x01878162, 0x02001050,
    0x01AC1FDA, 0x05BC52E4, 0x00006000, 0x000C0362, 0x00008000, 0x020000D0, 0x000C0362, 0x00008000,
    0x02000850, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001010, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x00146A5A, 0x20068120, 0x20000690, 0x02002050, 0x00000410, 0x00008000, 0x01876162, 0x02001050,
    0x01AC1FDA, 0x05BC52E4, 0x00006000, 0x000C0362, 0x00008000, 0x020000D0, 0x000C0362, 0x00008000,
    0x02000850, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001210, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000892, 0x00147AD8, 0x00146A5A, 0xC0000611, 0xC000002A, 0x200A8120, 0x20000890, 0x02002050,
    0x00000210, 0x00008000, 0x01838162, 0x02001050, 0x01AC1FDA, 0x05BC52E4, 0x00006000, 0x000C0362,
    0x00008000, 0x020000D0, 0x000C0362, 0x00008000, 0x02000850, 0x000C0362, 0x00008000, 0x00000000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001290, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000912, 0x00147AD8, 0x00146A5A, 0xC0000691, 0xC000002A, 0x00008000, 0x200B6120, 0x30000690,
    0x20000510, 0x02002050, 0x00004000, 0x01848162, 0x02001050, 0x01AC1FDA, 0x05BC52E4, 0x00006000,
    0x000C0362, 0x00008000, 0x020000D0, 0x000C0362, 0x00008000, 0x02000850, 0x000C0362, 0x00008000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001310, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000992, 0x00147AD8, 0x00146A5A, 0xC0000711, 0xC000002A, 0x00008000, 0x200C6120, 0x30000711,
    0x0004A35A, 0x20000590, 0x02002050, 0x00004000, 0x01858162, 0x02001050, 0x01AC1FDA, 0x05BC52E4,
    0x00006000, 0x000C0362, 0x00008000, 0x020000D0, 0x000C0362, 0x00008000, 0x02000850, 0x000C0362,
    0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001410, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000A92, 0x00147AD8, 0x00146A5A, 0xC0000711, 0xC000002A, 0x00008000, 0x200C6120, 0x30000990,
    0x20000690, 0x01AC1FDA, 0x05BC52E4, 0x00002000, 0x01858162, 0x02001050, 0x01AC1FDA, 0x05BC52E4,
    0x00006000, 0x000C0362, 0x00008000, 0x000C0362, 0x00008000, 0x020000D0, 0x000C0362, 0x00008000,
    0x02000850, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001410, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000A92, 0x00147AD8, 0x00146A5A, 0xC0000711, 0xC000002A, 0x00008000, 0x200C6120, 0x0004A35A,
    0x30000590, 0x01AC1FDA, 0x05BC52E4, 0x00004000, 0x01858162, 0x02001050, 0x01AC1FDA, 0x05BC52E4,
    0x00006000, 0x000C0362, 0x00008000, 0x000C0362, 0x00008000, 0x020000D0, 0x000C0362, 0x00008000,
    0x02000850, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001290, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000912, 0x00147AD8, 0x00146A5A, 0xC0000691, 0xC000002A, 0x00008000, 0x200B6120, 0x30000691,
    0x21AC1FDA, 0x200C0362, 0x00006000, 0x05BC52E4, 0x00006000, 0x01AC1FDA, 0x05BC52E4, 0x00006000,
    0x000C0362, 0x00008000, 0x020000D0, 0x000C0362, 0x00008000, 0x02000850, 0x000C0362, 0x00008000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001290, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000912, 0x00147AD8, 0x00146A5A, 0xC0000691, 0xC000002A, 0x00008000, 0x200B6120, 0x30000690,
    0x200C0363, 0x21AC1FDA, 0x00006000, 0x05BC52E4, 0x00006000, 0x01AC1FDA, 0x05BC52E4, 0x00006000,
    0x000C0362, 0x00008000, 0x020000D0, 0x000C0362, 0x00008000, 0x02000850, 0x000C0362, 0x00008000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001290, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000912, 0x00147AD8, 0x00146A5A, 0xC0000691, 0xC000002A, 0x00008000, 0x200B6120, 0x30000691,
    0x31AC1FDA, 0x200C0362, 0x00006000, 0x05BC52E4, 0x00006000, 0x01AC1FDA, 0x05BC52E4, 0x00006000,
    0x000C0362, 0x00008000, 0x020000D0, 0x000C0362, 0x00008000, 0x02000850, 0x000C0362, 0x00008000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001490, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000B12, 0x00147AD8, 0x00146A5A, 0xC0000891, 0xC000002A, 0x00008000, 0x200E6120, 0x30000791,
    0x21AC1FDA, 0x200C0363, 0x25BC52E4, 0x01AC1FDA, 0x05BC52E4, 0x00002000, 0x00008000, 0x000C0362,
    0x00008000, 0x01AC1FDA, 0x05BC52E4, 0x00006000, 0x000C0362, 0x00008000, 0x020000D0, 0x000C0362,
    0x00008000, 0x02000850, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001510, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000B92, 0x00147AD8, 0x00146A5A, 0xC0000911, 0xC000002A, 0x00008000, 0x200E6120, 0x30000791,
    0x21AC1FDA, 0x200C0363, 0x25BC52E4, 0x01AC1FDA, 0x05BC52E4, 0x008C2362, 0x00008000, 0x00008000,
    0x000C0362, 0x00008000, 0x01AC1FDA, 0x05BC52E4, 0x00006000, 0x000C0362, 0x00008000, 0x020000D0,
    0x000C0362, 0x00008000, 0x02000850, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000,
    0x068C0FDA, 0x00104A5A, 0x31B40FDB, 0x30001290, 0x20000710, 0x32102058, 0x32104058, 0x32106058,
    0x321081A0, 0x01820162, 0x02002AD0, 0x01B40FDA, 0x000C0362, 0x00008000, 0x058C1FD9, 0x05BC54F4,
    0x10000912, 0x00147AD8, 0x00146A5A, 0xC0000691, 0xC000002A, 0x00008000, 0x20000510, 0x21AC1FDA,
    0x000C0362, 0x00004000, 0x00008000, 0x000C0362, 0x00008000, 0x01AC1FDA, 0x05BC52E4, 0x00006000,
    0x000C0362, 0x00008000, 0x020000D0, 0x000C0362, 0x00008000, 0x02000850, 0x000C0362, 0x00008000,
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
