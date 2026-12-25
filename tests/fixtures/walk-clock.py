#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""When a loaded predicate has landed, for the path walk of C6000 Prototypes. Usage: IMAGE [be].

Each k leaves an address in A5 and returns a byte in A4. Its caller u writes A5 where that byte is not zero; on the other
way A0 is zero. It then loads A0 again and stores k's A5 where the new A0 is not zero. A callee's result is A5:A4 only where
some caller reads A5, so k must have it where the load has landed (SPRUFE8B 3.4, 4.2.5: five cycles after it issues):

  ka, ua   behind ADDKPC ..,4, which holds its packet five cycles (3.12 ADDKPC)
  kb, ub   behind BNOP ..,5, at the target
  kc, uc   in a protected fetch packet: the NOP 4 is in the header's PROT bit (3.10.2.2)
  kd, ud   behind a software loop of ten passes, which lasts longer than its first pass

and not where it has not, and the store still tests the old zero (controls):

  ke, ue   behind NOP 3
  kf, uf   a branch lands inside the NOP 5 behind the load, two cycles after it (not compressed)

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, compressed, linked at 0x1000; checked with TI dis6x), no firmware
bytes. C6000WalkClockTest.java "prepare" makes the twelve entry points, 0x40 apart.

The header at 0x115c is E2708000, not cl6x's E2608000: it leaves out uc's two NOP 4, but with a 16-bit CALLP in the packet it
does not set the PROT bit (bit 20) that stands for them. Checked with TI dis6x.

WORDS are the linked image's 32-bit words from 0x1000. A word that holds two 16-bit slots runs the one in its low
half first in either byte order (SPRUFE8B 3.10.2.3).
Source:

            .global ka, ua, kb, ub, kc, uc, kd, ud, ke, ue, kf, uf
            .sect ".text:first"
    ka:      MVK     .S1     0x400,A5
            LDBU    .D1T1   *A5,A4
            B       .S2     B3
            NOP     5
            .align  64
    ua:      STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     ka,B3
            MV      .L1     A4,A0
      [A0]  MVK     .S1     0,A5            ; where A0 is not zero A5 is written; on the other way A0 is known to be 0
            LDW     .D2T1   *B14[1],A0
            ADDKPC  .S2     ual,B4,4
    ual:
      [A0]  STW     .D2T1   A5,*B14[0]      ; tests the loaded word
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            B       .S2     B3
            NOP     5
            .align  64
    kb:      MVK     .S1     0x400,A5
            LDBU    .D1T1   *A5,A4
            B       .S2     B3
            NOP     5
            .align  64
    ub:      STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     kb,B3
            MV      .L1     A4,A0
      [A0]  MVK     .S1     0,A5            ; where A0 is not zero A5 is written; on the other way A0 is known to be 0
            LDW     .D2T1   *B14[1],A0
            BNOP    .S1     ubl,5
            NOP
    ubl:
      [A0]  STW     .D2T1   A5,*B14[0]      ; tests the loaded word
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            B       .S2     B3
            NOP     5
            .align  64
    kc:      MVK     .S1     0x400,A5
            LDBU    .D1T1   *A5,A4
            B       .S2     B3
            NOP     5
            .align  64
    uc:      STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     kc,B3
            MV      .L1     A4,A0
      [A0]  MVK     .S1     0,A5            ; where A0 is not zero A5 is written; on the other way A0 is known to be 0
            LDW     .D2T1   *B14[1],A0
            NOP     4
      [A0]  STW     .D2T1   A5,*B14[0]      ; tests the loaded word
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            B       .S2     B3
            NOP     5
            .align  64
    kd:      MVK     .S1     0x400,A5
            LDBU    .D1T1   *A5,A4
            B       .S2     B3
            NOP     5
            .align  64
    ud:      STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     kd,B3
            MV      .L1     A4,A0
      [A0]  MVK     .S1     0,A5            ; where A0 is not zero A5 is written; on the other way A0 is known to be 0
            MVK     .S2     9,B4
            MVC     .S2     B4,ILC
            NOP     3
            LDW     .D2T1   *B14[1],A0
            SPLOOP  1
    ||      ZERO    .L2     B5
            ADD     .L2     B5,1,B5
            SPKERNEL 0,0
    ||      ADD     .S2     B4,1,B4
      [A0]  STW     .D2T1   A5,*B14[0]      ; tests the loaded word
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            B       .S2     B3
            NOP     5
            .align  64
    ke:      MVK     .S1     0x400,A5
            LDBU    .D1T1   *A5,A4
            B       .S2     B3
            NOP     5
            .align  64
    ue:      STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     ke,B3
            MV      .L1     A4,A0
      [A0]  MVK     .S1     0,A5            ; where A0 is not zero A5 is written; on the other way A0 is known to be 0
            LDW     .D2T1   *B14[1],A0
            NOP     3
      [A0]  STW     .D2T1   A5,*B14[0]      ; still the old A0: never runs
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            B       .S2     B3
            NOP     5
            .align  64
            .sect ".text:second"
            .nocmp
    kf:      MVK     .S1     0x400,A5
            LDBU    .D1T1   *A5,A4
            B       .S2     B3
            NOP     5
            .align  64
    uf:      STW     .D2T2   B3,*B15--[2]
            CALLP   .S2     kf,B3
            MV      .L1     A4,A0
      [A0]  MVK     .S1     0,A5            ; where A0 is not zero A5 is written; on the other way A0 is known to be 0
            B       .S1     ufl
            NOP     3
            LDW     .D2T1   *B15[1],A0
            NOP     5
            MVK     .S1     0,A5
    ufl:
      [A0]  STW     .D2T1   A5,*B14[0]      ; two cycles after the load: still the old A0
            LDW     .D2T2   *++B15[2],B3
            NOP     4
            B       .S2     B3
            NOP     5
            .align  64
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x02820028, 0x01EF02CC, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0400000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0xFC1B31F7, 0x0AEE0246, 0x003822E4, 0x02048162, 0xC2B802F4, 0x6C6E71F7, 0x8C6E01EF, 0xEC608000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x01EF02CC, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0400000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0xFC1B31F7, 0x0AEE0246, 0x003822E4, 0x0C6EA20A, 0xC2B802F4, 0x6C6E71F7, 0x8C6E01EF, 0xED608000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x01EF02CC, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0400000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0xFC1B31F7, 0x0AEE0246, 0x003822E4, 0xC2B802F4, 0x01EF71F7, 0x00008000, 0x00000000, 0xE2708000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x01EF02CC, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0400000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0xFC1B31F7, 0x0AEE0246, 0xDA6F2A13, 0x00004000, 0x003822E4, 0x06A70C66, 0x1C6626D1, 0xECE0A400,
    0x021021A2, 0xC2B802F4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000,
    0x02820028, 0x01EF02CC, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0xE0400000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0xFC1B31F7, 0x0AEE0246, 0x003822E4, 0x00004000, 0xC2B802F4, 0x6C6E71F7, 0x8C6E01EF, 0xEC608000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x02820028, 0x02140214, 0x000C0362, 0x00008000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x01BC54F6, 0x1FFFF812, 0x00100FD8, 0xC2800028, 0x00000490, 0x00004000, 0x003C22E4, 0x00008000,
    0x02800028, 0xC2B802F4, 0x01BC52E6, 0x00006000, 0x000C0362, 0x00008000, 0x00000000, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(struct.pack(f"{endian}{len(WORDS)}I", *WORDS))


if __name__ == "__main__":
    main()
