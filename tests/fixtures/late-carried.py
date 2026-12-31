#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A late result held where control comes in, or seems to leave, before it lands. Usage: IMAGE [be].

  loop (1000)   a loop that loads its next element in its branch's delay slots and uses the one before it, two cycles
                before the load lands. On both ways in to the loop a load into A3 is in flight for the same two cycles
                (SPRUFE8B 3.4, 4.2.5), so one commit behind the reader at 1020 is right on both.
  burst (1240)  a one-cycle loop entered with a branch in each of the five cycles before it, then an epilogue that reads
                A10 before its restore from the stack lands. The first four branches always land before the loop is left:
                none of the five is in flight in the epilogue (4.2.6).

Controls, whose warning must stay. The first five are loop with one change, the last is burst with one:
  none (1060)   a third way in brings no load.
  soon (10c0)   the branch's load lands a cycle earlier than the one before the loop.
  alone (1120)  the branch's load also runs where the branch does not go; nothing would commit it there.
  flag (1180)   A0 is written between the branch and the load, so one may run without the other (3.6).
  two (11e0)    a second load into A3 issues in the branch's own packet and lands in between.
  gap (12a0)    the first of the five branches may not go: the epilogue may issue with the others in flight.

C6000LateCarriedTest.java prepare declares the functions.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000. Source:

            .global loop, none, soon, alone, flag, two, burst, gap
            .sect ".text"
    loop:   LDW     .D1T1   *A4++[1],A3
            MVK     .S1     1,A0
            MVK     .S1     0,A5
            NOP     4
      [A0]  LDW     .D1T1   *A4++[1],A3
            MV      .L2X    A6,B4
    loopl:  NOP     2
            LDW     .D2T1   *+B4[B5],A7
    ||      MV      .S1     A3,A8           ; the element before
            AND     .L1     4,A3,A0         ; the new one
            MV      .L2X    A8,B5
            NOP     5
            ADD     .L1     A7,A5,A5
      [A0]  BNOP    .S1     loopl,3
      [A0]  LDW     .D1T1   *A4++[1],A3
            NOP     1
            MV      .L1     A5,A4
            BNOP    .S2     B3,5
            .align  32
    none:   LDW     .D1T1   *A4++[1],A3
            MVK     .S1     1,A0
            MVK     .S1     0,A5
            NOP     4
            MV      .L1     A8,A1
      [A1]  BNOP    .S1     nonel,5
      [A0]  LDW     .D1T1   *A4++[1],A3
            MV      .L2X    A6,B4
    nonel:  NOP     2
            LDW     .D2T1   *+B4[B5],A7
    ||      MV      .S1     A3,A8           ; the element before
            AND     .L1     4,A3,A0         ; the new one
            MV      .L2X    A8,B5
            NOP     5
            ADD     .L1     A7,A5,A5
      [A0]  BNOP    .S1     nonel,3
      [A0]  LDW     .D1T1   *A4++[1],A3
            NOP     1
            MV      .L1     A5,A4
            BNOP    .S2     B3,5
            .align  32
    soon:   LDW     .D1T1   *A4++[1],A3
            MVK     .S1     1,A0
            MVK     .S1     0,A5
            NOP     4
      [A0]  LDW     .D1T1   *A4++[1],A3
            MV      .L2X    A6,B4
    soonl:  NOP     2
            LDW     .D2T1   *+B4[B5],A7
    ||      MV      .S1     A3,A8           ; the element before
            AND     .L1     4,A3,A0         ; the new one
            MV      .L2X    A8,B5
            NOP     5
            ADD     .L1     A7,A5,A5
      [A0]  BNOP    .S1     soonl,2
      [A0]  LDW     .D1T1   *A4++[1],A3
            NOP     2
            MV      .L1     A5,A4
            BNOP    .S2     B3,5
            .align  32
    alone:   LDW     .D1T1   *A4++[1],A3
            MVK     .S1     1,A0
            MVK     .S1     0,A5
            NOP     4
      [A0]  LDW     .D1T1   *A4++[1],A3
            MV      .L2X    A6,B4
    alonel:  NOP     2
            LDW     .D2T1   *+B4[B5],A7
    ||      MV      .S1     A3,A8           ; the element before
            AND     .L1     4,A3,A0         ; the new one
            MV      .L2X    A8,B5
            NOP     5
            ADD     .L1     A7,A5,A5
      [A0]  BNOP    .S1     alonel,3
            LDW     .D1T1   *A4++[1],A3
            NOP     1
            MV      .L1     A5,A4
            BNOP    .S2     B3,5
            .align  32
    flag:   LDW     .D1T1   *A4++[1],A3
            MVK     .S1     1,A0
            MVK     .S1     0,A5
            NOP     4
      [A0]  LDW     .D1T1   *A4++[1],A3
            MV      .L2X    A6,B4
    flagl:  NOP     2
            LDW     .D2T1   *+B4[B5],A7
    ||      MV      .S1     A3,A8           ; the element before
            AND     .L1     4,A3,A0         ; the new one
            MV      .L2X    A8,B5
            NOP     5
            ADD     .L1     A7,A5,A5
      [A0]  BNOP    .S1     flagl,2
            AND     .L1     2,A8,A0
      [A0]  LDW     .D1T1   *A4++[1],A3
            NOP     1
            MV      .L1     A5,A4
            BNOP    .S2     B3,5
            .align  32
    two:   LDW     .D1T1   *A4++[1],A3
            MVK     .S1     1,A0
            MVK     .S1     0,A5
            NOP     4
      [A0]  LDW     .D1T1   *A4++[1],A3
            MV      .L2X    A6,B4
    twol:  NOP     2
            LDW     .D2T1   *+B4[B5],A7
    ||      MV      .S1     A3,A8           ; the element before
            AND     .L1     4,A3,A0         ; the new one
            MV      .L2X    A8,B5
            NOP     5
            ADD     .L1     A7,A5,A5
      [A0]  BNOP    .S1     twol,3
    ||[A0]  LDW     .D1T1   *A4++[1],A3
      [A0]  LDW     .D1T1   *A4++[1],A3
            NOP     1
            MV      .L1     A5,A4
            BNOP    .S2     B3,5
            .align  32
    burst:  STW     .D2T1   A10,*B15--[2]
    ||      MV      .L2X    A4,B1
    ||      MV      .L1     A6,A2
            MV      .L1X    B4,A10
    ||      MVK     .S1     0,A5
            NOP     5
              B       .S1     burstl
            B       .S1     burstl
            B       .S1     burstl
            B       .S1     burstl
            B       .S1     burstl
    burstl:   ADD     .L1     A10,A5,A5
    ||[B1]  SUB     .L2     B1,1,B1
    ||[B1]  B       .S1     burstl
            LDW     .D2T1   *++B15[2],A10
    ||      B       .S2     B3
            NOP     3
            MV      .L1     A10,A4          ; from before the restore
            ADD     .L1     A4,A5,A4
            .align  32
    gap:  STW     .D2T1   A10,*B15--[2]
    ||      MV      .L2X    A4,B1
    ||      MV      .L1     A6,A2
            MV      .L1X    B4,A10
    ||      MVK     .S1     0,A5
            NOP     5
     [A2]     B       .S1     gapl
            B       .S1     gapl
            B       .S1     gapl
            B       .S1     gapl
            B       .S1     gapl
    gapl:   ADD     .L1     A10,A5,A5
    ||[B1]  SUB     .L2     B1,1,B1
    ||[B1]  B       .S1     gapl
            LDW     .D2T1   *++B15[2],A10
    ||      B       .S2     B3
            NOP     3
            MV      .L1     A10,A4          ; from before the restore
            ADD     .L1     A4,A5,A4
            .align  32
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x01903664, 0x000000A8, 0x02800028, 0x00006000, 0xC1903664, 0x02181FDA, 0x00002000, 0x0390AAE5,
    0x040C06A0, 0x000C8F58, 0x02A01FDA, 0x00008000, 0x0294E078, 0xCFFE6120, 0xC1903664, 0x00000000,
    0x02140FD8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01903664, 0x000000A8, 0x02800028, 0x00006000, 0x00A00FD8, 0x8008A120, 0xC1903664, 0x02181FDA,
    0x00002000, 0x0390AAE5, 0x040C06A0, 0x000C8F58, 0x02A01FDA, 0x00008000, 0x0294E078, 0xC0006120,
    0xC1903664, 0x00000000, 0x02140FD8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01903664, 0x000000A8, 0x02800028, 0x00006000, 0xC1903664, 0x02181FDA, 0x00002000, 0x0390AAE5,
    0x040C06A0, 0x000C8F58, 0x02A01FDA, 0x00008000, 0x0294E078, 0xCFFE4120, 0xC1903664, 0x00002000,
    0x02140FD8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01903664, 0x000000A8, 0x02800028, 0x00006000, 0xC1903664, 0x02181FDA, 0x00002000, 0x0390AAE5,
    0x040C06A0, 0x000C8F58, 0x02A01FDA, 0x00008000, 0x0294E078, 0xCFFE6120, 0x01903664, 0x00000000,
    0x02140FD8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01903664, 0x000000A8, 0x02800028, 0x00006000, 0xC1903664, 0x02181FDA, 0x00002000, 0x0390AAE5,
    0x040C06A0, 0x000C8F58, 0x02A01FDA, 0x00008000, 0x0294E078, 0xCFFE4120, 0x00204F58, 0xC1903664,
    0x00000000, 0x02140FD8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01903664, 0x000000A8, 0x02800028, 0x00006000, 0xC1903664, 0x02181FDA, 0x00002000, 0x0390AAE5,
    0x040C06A0, 0x000C8F58, 0x02A01FDA, 0x00008000, 0x0294E078, 0xCFFE6121, 0xC1903664, 0xC1903664,
    0x00000000, 0x02140FD8, 0x008CA362, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x053C54F5, 0x00901FDB, 0x01180FD8, 0x05101FD9, 0x02800028, 0x00008000, 0x00000590, 0x00000590,
    0x00000190, 0x00000190, 0x00000190, 0x02954079, 0x4087E05B, 0x40000190, 0x053C52E5, 0x000C0362,
    0x00004000, 0x02280FD8, 0x02148078, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x053C54F5, 0x00901FDB, 0x01180FD8, 0x05101FD9, 0x02800028, 0x00008000, 0xA0000590, 0x00000590,
    0x00000190, 0x00000190, 0x00000190, 0x02954079, 0x4087E05B, 0x40000190, 0x053C52E5, 0x000C0362,
    0x00004000, 0x02280FD8, 0x02148078, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
]

def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
