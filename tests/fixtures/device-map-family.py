#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A C674x device map on evidence of its family. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. Addresses and keys from SPRUFK5A
(INTMUX1, PDCCMD), SPRUH79C (SYSCFG0 KICK0R/KICK1R and their keys; EMIFA CE3CFG and SDCR)
and the data sheets' memory maps (SPRS590G, SPRS591F, SPRS587F, SPRS377F); MVK, MVKH, STW, B
and NOP from SPRUFE8B. No compiler output.

  1000 main   A3 = INTMUX1, B4 = PDCCMD                 the megamodule
              A4 = 83E7 0B13h, A5 = KICK0R               the SYSCFG unlock
              A6 = 95A4 F1E0h, A7 = KICK1R
              B5 = 01D1 0000h                            McBSP0: the C6746 and C6748 only
              B6 = 6000 0000h ; LDW *B6,B9               read in EMIFA CS2
              B7 = 6800 0014h                            CE3CFG
              A8 = 6800 0000h ; STW A4,*+A8[2]           EMIFA: SDCR written
              A9 = 6666 6667h                            the divide-by-ten multiplier, in CS5
              B B3 ; NOP 5

The C6746 and C6748 share the map that is made: McBSP0, uPP, VPIF, Timer2/3, SPI1 at
01F0 E000h, L2 RAM of 256K with its second address mapped onto it, DDR2, EMIFA SDRAM (SDCR
written); not
SATA, the LCD controller, USB1 or the on-chip RAM, which the C6746 lacks. CS2 and CS3 are
volatile; CS4 and CS5 are not made (a constant built in CS5 is no access).
"""

from pathlib import Path
import struct
import sys

B_B3, NOP5 = 0x000C0362, 0x00008000
LDW_B6_B9 = (9 << 23) | (6 << 18) | (1 << 9) | (1 << 7) | (6 << 4) | (1 << 2) | (1 << 1)  # LDW .D2T2 *+B6[0],B9
STW_A4_A8_2 = (4 << 23) | (8 << 18) | (2 << 13) | (1 << 9) | (7 << 4) | (1 << 2)  # STW .D1T1 A4,*+A8[2]


def load(reg, value, side=0):
    """MVK (low half) and MVKH (high half) of value into a register: two words."""
    return [(reg << 23) | ((value & 0xFFFF) << 7) | 0x28 | (side << 1),
            (reg << 23) | (((value >> 16) & 0xFFFF) << 7) | 0x68 | (side << 1)]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    words = (load(3, 0x01800104) + load(4, 0x01810000, 1) + load(4, 0x83E70B13) + load(5, 0x01C14038)
             + load(6, 0x95A4F1E0) + load(7, 0x01C1403C) + load(5, 0x01D10000, 1) + load(6, 0x60000000, 1)
             + load(7, 0x68000014, 1) + load(8, 0x68000000) + load(9, 0x66666667) + [LDW_B6_B9, STW_A4_A8_2, B_B3, NOP5])
    image = b"".join(struct.pack(endian + "I", w) for w in words)
    Path(sys.argv[1]).write_bytes(image + bytes(0x100 - len(image)))


if __name__ == "__main__":
    main()
