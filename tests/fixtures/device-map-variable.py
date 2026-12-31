#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A word that holds a peripheral's base, referred to before the device map is made. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. The code is device-map-unlock's
(the megamodule, and the SYSCFG unlock: a C674x map). Behind it, data, which the test's prepare
makes a block that is not executable, as initialized variables are:

  1080  0000 1090h    a pointer to 1090, as a table of C6000 Auto-Init Tables types it: the
                      test's prepare makes it before analysis
  1084  0000 1094h    a pointer to 1094, the same
  1090  01C1 4000h    SYSCFG0's base (SPRUH79C): a variable that holds a peripheral's address
  1094  01E3 0000h    an address in no block of the map

Ghidra's operand reference analysis makes 1090 a pointer only where SYSCFG0 is memory when it
looks at the reference from 1080, and it looks before the device map is made. The device map
gives it that reference again: 1090 is a pointer. 1094, whose address is in no block, is not.
MVK, MVKH, B and NOP from SPRUFE8B. No compiler output.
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
             + load(6, 0x95A4F1E0) + load(7, 0x01C1403C) + [B_B3, NOP5])
    image = bytearray(0x100)
    for index, word in enumerate(words):
        struct.pack_into(endian + "I", image, 4 * index, word)
    for at, word in ((0x80, 0x1090), (0x84, 0x1094), (0x90, 0x01C14000), (0x94, 0x01E30000)):
        struct.pack_into(endian + "I", image, at, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
