#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The C674x megamodule map, applied in Auto. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. Register addresses from SPRUFK5A
(INTMUX1, interrupt selector; PDCCMD, power-down controller); MVK, MVKH, LDW, B and NOP from
SPRUFE8B. No compiler output.

  1000 main   MVK 0x0104,A3 ; MVKH 0x0180,A3     A3 = INTMUX1
              MVK 0x0000,B4 ; MVKH 0x0181,B4     B4 = PDCCMD
              LDW *A3,A5 ; NOP 4                 reads INTMUX1
              B B3 ; NOP 5

Two parts of the megamodule, so Auto applies the map: a volatile block at 0180 0000h, and the
registers named; the LDW refers to INTMUX1.
"""

from pathlib import Path
import struct
import sys

B_B3, NOP5, NOP4 = 0x000C0362, 0x00008000, 0x00006000
LDW_A3_A5 = (5 << 23) | (3 << 18) | (1 << 9) | (6 << 4) | (1 << 2)  # LDW .D1T1 *+A3[0],A5


def mvk(reg, value, side=0):
    return (reg << 23) | ((value & 0xFFFF) << 7) | 0x28 | (side << 1)


def mvkh(reg, value, side=0):
    return (reg << 23) | ((value & 0xFFFF) << 7) | 0x68 | (side << 1)


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    words = [mvk(3, 0x0104), mvkh(3, 0x0180), mvk(4, 0x0000, 1), mvkh(4, 0x0181, 1), LDW_A3_A5, NOP4, B_B3, NOP5]
    image = b"".join(struct.pack(endian + "I", w) for w in words)
    Path(sys.argv[1]).write_bytes(image + bytes(0x100 - len(image)))


if __name__ == "__main__":
    main()
