#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A C674x device map on the SYSCFG unlock written through SYSCFG0's base. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. Addresses and keys from SPRUFK5A
(INTMUX1, PDCCMD) and SPRUH79C (SYSCFG0 at 01C1 4000h, KICK0R/KICK1R at 38h/3Ch and their
keys, 10.5.5); MVK, MVKH, STW, B and NOP from SPRUFE8B. No compiler output.

  1000 main   A3 = INTMUX1, B4 = PDCCMD                 the megamodule
              A4 = 83E7 0B13h, A6 = 95A4 F1E0h           the keys
              A5 = 01C1 4000h                            SYSCFG0
              STW A4,*+A5[0Eh] ; STW A6,*+A5[0Fh]        KICK0R, KICK1R
              B B3 ; NOP 5

The kick registers' addresses are never built, only written (by constant propagation's
references), as by code that loads the block's base from a variable. The expectations are the
unlock fixture's: every device stays a candidate.
"""

from pathlib import Path
import struct
import sys

B_B3, NOP5 = 0x000C0362, 0x00008000


def load(reg, value, side=0):
    """MVK (low half) and MVKH (high half) of value into a register: two words."""
    return [(reg << 23) | ((value & 0xFFFF) << 7) | 0x28 | (side << 1),
            (reg << 23) | (((value >> 16) & 0xFFFF) << 7) | 0x68 | (side << 1)]


def stw(src, base, word):
    """STW .D1T1 src,*+base[word]: A registers."""
    return (src << 23) | (base << 18) | (word << 13) | (1 << 9) | (7 << 4) | (1 << 2)


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    words = (load(3, 0x01800104) + load(4, 0x01810000, 1) + load(4, 0x83E70B13) + load(6, 0x95A4F1E0)
             + load(5, 0x01C14000) + [stw(4, 5, 0xE), stw(6, 5, 0xF), B_B3, NOP5])
    image = b"".join(struct.pack(endian + "I", w) for w in words)
    Path(sys.argv[1]).write_bytes(image + bytes(0x100 - len(image)))


if __name__ == "__main__":
    main()
