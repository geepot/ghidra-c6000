#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A look-back through a branch latched in another's delay slots. Usage: IMAGE [be].

Each routine is a switch over 0..3 on A4. Its guard, or its dispatch, reads a register set before a nest of three branches
on A0: one to v, one on the other sense to the switch, one from v on to w. The last lands in v's code, so the nest is latched.

  data (1000)    [A0] B dl; dl jumps on to the guard, which compares with B4 = 3.
  held (1140)    control: the same, but the test adds a data reference to hl (1200), which may then be entered with another B4.
  base (1240)    [A0] B bl, the guard itself; the table's address is in B5 from before the branches.
  header (1440)  as data, with a fetch packet's header (145c) between [A0] B el and the packet it lands behind. Bit 0 of that
                 header is 0: with 1, a header counted as an instruction would look parallel with the next one.

A latched branch that is decoded again gets a data reference to its own target; the test sets those.
C6000LatchLookBackTest.java prepare declares the four routines; the table (k0 to k3) is at 1c00, and behind it lie three
pointers of another.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, compact code; linked at 0x1000; checked with TI dis6x), no
firmware bytes.

WORDS are the linked image's 32-bit words from 0x1000 and DATA those at 0x1c00; the image is zero between the two.
Source:

            .global data, header, held, base, bl, k0, k1, k2, k3, other, dl, el, hl
    tbl:    .set    1c00h                   ; k0 to k3, which the fixture puts there
    SWITCH  .macro  l, g, d
            .align  256                     ; past what a look-back decodes
    l:      B       .S1     g               ; the second jump
            ADD     .D1     A7,4,A7
            NOP     4
            MVK     .S1     44,A4           ; not reached
    g:      CMPLTU  .L2X    B4,A3,B0
      [!B0] BNOP    .S1     d,5
            BNOP    .S2     B3,4
            MVK     .S1     99,A4
    d:      MVKL    .S2     tbl,B5
            MVKH    .S2     tbl,B5
            SHL     .S1     A3,2,A3
            ADD     .L1X    A3,B5,A3
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
            .align  32
            .endm
    NEST    .macro  l, v, w
            CMPEQ   .L1     0,A6,A0         ; alone, so bit 0 of a header in this fetch packet is 0
            MVK     .S2     3,B4            ; the limit
    ||      MV      .S1     A4,A3
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     1,A6
            MVK     .S1     2,A7
      [!A0] B       .S1     v
      [A0]  B       .S1     l               ; in the other's delay slots
      [!A0] B       .S1     w               ; lands two packets into v's code, so the nest is latched
            MVK     .S1     2,A7
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     1,A6            ; and lands behind this one
            MVK     .S1     55,A4
            BNOP    .S2     B3,5
    v:      MVK     .S1     77,A4
            MVK     .S1     1,A6
            BNOP    .S2     B3,5            ; not reached
    w:      MVK     .S1     78,A4
            BNOP    .S2     B3,5
            .endm
            .sect ".text:first"
            .nocmp
    data:   NEST    dl, dv, dw
            SWITCH  dl, dg, dd
    held:   NEST    hl, hv, hw
            SWITCH  hl, hg, hd
    base:   CMPEQ   .L1     0,A6,A0
            MVKL    .S2     tbl,B5          ; the table, for the code at bl
            MVKH    .S2     tbl,B5
    ||      MV      .S1     A4,A3
      [!A0] B       .S1     bv
      [A0]  B       .S1     bl
      [!A0] B       .S1     bw
            NOP     2
            MVK     .S1     1,A6
            MVK     .S1     2,A7
            MVK     .S1     55,A4
            BNOP    .S2     B3,5
            .loop   44                      ; not reached, longer than a look-back decodes
            ADD     .D1     A8,1,A8
            .endloop
    bv:     MVK     .S1     77,A4
            MVK     .S1     1,A6
            BNOP    .S2     B3,5            ; not reached
    bw:     MVK     .S1     78,A4
            BNOP    .S2     B3,5
    bl:     CMPLTU  .L2X    3,A3,B0
      [!B0] BNOP    .S1     bd,5
            BNOP    .S2     B3,4
            MVK     .S1     99,A4
    bd:     SHL     .S1     A3,2,A3
            ADD     .L1X    A3,B5,A3
            LDW     .D1T1   *+A3[0],A3
            NOP     4
            BNOP    .S2X    A3,5
            .align  32
            .sect ".text:second"
    k0:     MVK     .S1     10,A4
            BNOP    .S2     B3,5
    k1:     MVK     .S1     11,A4
            BNOP    .S2     B3,5
    k2:     MVK     .S1     12,A4
            BNOP    .S2     B3,5
    k3:     MVK     .S1     13,A4
            BNOP    .S2     B3,5
    other:  MVK     .S1     14,A4           ; in the pointers behind the table
            BNOP    .S2     B3,5
            .align  64
    header: NEST    el, ev, ew
            SWITCH  el, eg, ed
"""

from pathlib import Path
import struct
import sys

WORDS = [
    0x00180A58, 0x020001AB, 0x019006A0, 0x030000A8, 0x03800128, 0x030000A8, 0x03800128, 0xD0000810,
    0xC0001C10, 0xD0000590, 0x03800128, 0x030000A8, 0x03800128, 0x030000A8, 0x02001BA8, 0x008CA362,
    0x020026A8, 0x030000A8, 0x008CA362, 0x02002728, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000210, 0x039C8940, 0x00006000, 0x02001628, 0x000C9BFA, 0x3008A120, 0x008C8362, 0x020031A8,
    0x028E002A, 0x0280006A, 0x018C4CA0, 0x01947078, 0x018C0264, 0x00006000, 0x008CB362, 0x00000000,
    0x00180A58, 0x020001AB, 0x019006A0, 0x030000A8, 0x03800128, 0x030000A8, 0x03800128, 0xD0000810,
    0xC0001410, 0xD0000590, 0x03800128, 0x030000A8, 0x03800128, 0x030000A8, 0x02001BA8, 0x008CA362,
    0x020026A8, 0x030000A8, 0x008CA362, 0x02002728, 0x008CA362, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000210, 0x039C8940, 0x00006000, 0x02001628, 0x000C9BFA, 0x3008A120, 0x008C8362, 0x020031A8,
    0x028E002A, 0x0280006A, 0x018C4CA0, 0x01947078, 0x018C0264, 0x00006000, 0x008CB362, 0x00000000,
    0x00180A58, 0x028E002A, 0x0280006B, 0x019006A0, 0xD0001C10, 0xC0001E90, 0xD0001D90, 0x00002000,
    0x030000A8, 0x03800128, 0x02001BA8, 0x008CA362, 0x04202940, 0x04202940, 0x04202940, 0x04202940,
    0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940,
    0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940,
    0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940,
    0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940,
    0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940, 0x04202940,
    0x020026A8, 0x030000A8, 0x008CA362, 0x02002728, 0x008CA362, 0x000C7BDA, 0x3009A120, 0x008C8362,
    0x020031A8, 0x018C4CA0, 0x01947078, 0x018C0264, 0x00006000, 0x008CB362, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0xA1EF4A12, 0xA1EF6A12, 0xA1EF8A12, 0xA1EFAA12, 0xA1EFCA12, 0x00000000, 0x00000000, 0xE3E00000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x62130326, 0x2312624E, 0x23124392, 0x04FA4392, 0xC0001810, 0x439205BA, 0x43922312, 0xEDE08002,
    0xF2322312, 0xAA52A1EF, 0xA1EF2312, 0xA1EFCA52, 0x00000000, 0x00000000, 0x00000000, 0xE1E00000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000190, 0x039C8940, 0x8A326C6E, 0x000C9BFA, 0x300CA120, 0x627281EF, 0x028E002A, 0xE4800000,
    0x0280006A, 0x018C4CA0, 0x01947078, 0x018C0264, 0x00006000, 0x008CB362, 0x00000000, 0x00000000,
]
DATA = [
    0x00001400, 0x00001404, 0x00001408, 0x0000140C, 0x00001410, 0x00001410, 0x00001410, 0x00000000,
]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = struct.pack(f"{endian}{len(WORDS)}I", *WORDS).ljust(0xC00, b"\0")
    Path(sys.argv[1]).write_bytes(image + struct.pack(f"{endian}{len(DATA)}I", *DATA))


if __name__ == "__main__":
    main()
