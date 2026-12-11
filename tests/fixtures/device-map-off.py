#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The C674x megamodule map, left alone in Auto. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. Register addresses from SPRUFK5A;
MVK, MVKH, B and NOP from SPRUFE8B. No compiler output.

  1000 main   MVK 0x0000,A3 ; MVKH 0x0180,A3     A3 = 0180 0000h, EVTFLAG0: not counted
              MVK 0x0000,B4 ; MVKH 0x0184,B4     B4 = 0184 0000h, L2CFG: one part
              B B3 ; NOP 5

Known-bad: an address at the start of the register space and one part of the megamodule do not
show that this is a C674x or C64x+, so Auto makes no block and names nothing.
"""

from pathlib import Path
import struct
import sys

B_B3, NOP5 = 0x000C0362, 0x00008000


def mvk(reg, value, side=0):
    return (reg << 23) | ((value & 0xFFFF) << 7) | 0x28 | (side << 1)


def mvkh(reg, value, side=0):
    return (reg << 23) | ((value & 0xFFFF) << 7) | 0x68 | (side << 1)


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    words = [mvk(3, 0x0000), mvkh(3, 0x0180), mvk(4, 0x0000, 1), mvkh(4, 0x0184, 1), B_B3, NOP5]
    image = b"".join(struct.pack(endian + "I", w) for w in words)
    Path(sys.argv[1]).write_bytes(image + bytes(0x100 - len(image)))


if __name__ == "__main__":
    main()
