#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Programs saved with language version 3.0 (128-bit context register). Usage: IMAGE [be].

data/latched-compact-{le,be}-v3.gzf hold the program below, imported and analysed in Ghidra 12.1.4, the oldest
supported version, by a build whose languages were version 3.0. f has everything a program of that version keeps
in context: compact slots with their header's bits (c_is16, c_br, c_prot: the LDWs' four NOP cycles are the
header's PROT bit, SPRUFE8B 3.10.2.2), two branches that issue in each other's delay slots (3.4, 4.2.6), latched
with their landings (c_inert*, c_latch_t, c_land*), and a register that a packet member reads while another
writes it (3.5), held back (c_staged, c_defer*, c_cm1*). Opening it moves every field to the wider register.

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi, .text linked at 0x1000), no firmware bytes. Source:

            .text
            .global f, g
    f:      MV.L1   A4,A5
            ADD.L1  A5,A6,A5
            LDW.D1T1 *A4[1],A3
            NOP     4
            ADD.L1  A3,A5,A5
            LDW.D1T1 *A4[0],A0
            NOP     4
            [A0]  B.S1  fa
            MV.L1   A5,A7
         || [!A0] B.S1  fb
            MVK.S1  1,A5
         || MV.L1   A5,A8
            ADD.L1  A7,A8,A8
            NOP     3
            MVK.S1  9,A8
    fa:     MV.L1   A8,A4
            BNOP.S2 B3,5
    fb:     ADD.L1  A8,A8,A4
            BNOP.S2 B3,5
            .align 32
    g:      SUB.L1  A4,A6,A4
            BNOP.S2 B3,5
"""
from pathlib import Path
import shutil
import sys

if __name__ == "__main__":
    endian = "be" if len(sys.argv) > 2 and sys.argv[2] == "be" else "le"
    shutil.copyfile(Path(__file__).with_name("data") / f"latched-compact-{endian}-v3.gzf", sys.argv[1])
