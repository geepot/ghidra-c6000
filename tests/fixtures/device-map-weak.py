#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The megamodule map without a device map. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. Addresses from SPRUFK5A (INTMUX1,
PDCCMD) and SPRS590G's memory map (UART0, I2C0); MVK, MVKH, B and NOP from SPRUFE8B. No
compiler output.

  1000 main   A3 = INTMUX1, B4 = PDCCMD                 the megamodule
              A4 = 01C4 2000h, A5 = 01C2 2000h           UART0, I2C0
              B B3 ; NOP 5

Known-bad: two peripheral blocks, neither a system block, are no evidence of the family:
the megamodule map is made, no device block.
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
    words = load(3, 0x01800104) + load(4, 0x01810000, 1) + load(4, 0x01C42000) + load(5, 0x01C22000) + [B_B3, NOP5]
    image = b"".join(struct.pack(endian + "I", w) for w in words)
    Path(sys.argv[1]).write_bytes(image + bytes(0x100 - len(image)))


if __name__ == "__main__":
    main()
