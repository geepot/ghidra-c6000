#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The C6747 map, with the image in L2 RAM at its second address. Usage: IMAGE [be].

Load at 0x11800000 with auto-analysis and 0x11800000 as the entry. Addresses and keys from
SPRUFK5A (INTMUX1, PDCCMD), SPRUH91D (SYSCFG0 KICK0R/KICK1R and their keys) and SPRS377F's
memory maps; MVK, MVKH, B and NOP from SPRUFE8B. No compiler output.

  11800000    A3 = INTMUX1, B4 = PDCCMD                 the megamodule
              A4 = 83E7 0B13h, A5 = KICK0R               the SYSCFG unlock
              A6 = 95A4 F1E0h, A7 = KICK1R
              B5 = 01D0 8000h                            McASP2 control: the C6747 only
              B B3 ; NOP 5

The C6747's map: McASP2, SPI1 at 01E1 2000h, the LCD controller, USB1, eQEP, the on-chip
RAM, EMIFB and its SDRAM of 256M; no SYSCFG1, McBSP or DDR2. L2 RAM is the image and the
rest of 1180 0000h..1183 FFFFh; L2 RAM at 0080 0000h is not mapped onto it: in Auto that
takes a read or write there.
"""

from pathlib import Path
import struct
import sys

B_B3, NOP5 = 0x000C0362, 0x00008000


def load(reg, value, side=0):
    """MVK (low half) and MVKH (high half) of value into a register: two words."""
    return [(reg << 23) | ((value & 0xFFFF) << 7) | 0x28 | (side << 1),
            (reg << 23) | (((value >> 16) & 0xFFFF) << 7) | 0x68 | (side << 1)]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    words = (load(3, 0x01800104) + load(4, 0x01810000, 1) + load(4, 0x83E70B13) + load(5, 0x01C14038)
             + load(6, 0x95A4F1E0) + load(7, 0x01C1403C) + load(5, 0x01D08000, 1) + [B_B3, NOP5])
    image = b"".join(struct.pack(endian + "I", w) for w in words)
    Path(sys.argv[1]).write_bytes(image + bytes(0x100 - len(image)))


if __name__ == "__main__":
    main()
