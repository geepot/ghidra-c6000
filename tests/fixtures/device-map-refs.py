#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Device map references: what the first pass made stays; a read in local L2 RAM. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. Addresses and keys from SPRUFK5A
(INTMUX1, PDCCMD) and SPRUH79C (SYSCFG0 at 01C1 4000h, KICK0R/KICK1R at 38h/3Ch and their
keys, 10.5.5); MVK, MVKH, STW, B and NOP from SPRUFE8B. No compiler output.

  1000 main   A3 = INTMUX1, B4 = PDCCMD                 the megamodule
              A4 = 83E7 0B13h, A6 = 95A4 F1E0h           the keys
              A5 = 01C1 4000h                            SYSCFG0
              STW A4,*+A5[0Eh] ; STW A6,*+A5[0Fh]        KICK0R, KICK1R
              A7 = 1FFCh ; LDW *+A7[1],A8                a small integer as a base
              A11 = 10F0h ; LDW *A11,A9 ; NOP 4            a base loaded from a variable
              LDW *+A9[4],A10                            a read in local L2 RAM
        10F0  0080 0000h                                 the variable
              B B3 ; NOP 5

The unlock as in device-map-stores. Constant propagation takes A7's 1FFCh for a base and gives
the load a reference to 2000h, outside memory and outside every device's map (above the image,
so not under Min absolute reference, which defaults to the lowest block's start, 1000h). The device map
removes such references only where its second pass added them, so this one, from the first
pass, stays. The read at 0080 0010h, through a base loaded from a variable, is the code using
L2 RAM at its local address (SPRS590G, SPRS377F memory maps), so Auto makes it there and maps
the second address onto it. The other
expectations are the unlock fixture's.
"""

from pathlib import Path
import struct
import sys

B_B3, NOP4, NOP5 = 0x000C0362, 0x00006000, 0x00008000


def load(reg, value, side=0):
    """MVK (low half) and MVKH (high half) of value into a register: two words."""
    return [(reg << 23) | ((value & 0xFFFF) << 7) | 0x28 | (side << 1),
            (reg << 23) | (((value >> 16) & 0xFFFF) << 7) | 0x68 | (side << 1)]


def stw(src, base, word):
    """STW .D1T1 src,*+base[word]: A registers."""
    return (src << 23) | (base << 18) | (word << 13) | (1 << 9) | (7 << 4) | (1 << 2)


def ldw(dst, base, word):
    """LDW .D1T1 *+base[word],dst: A registers (mode 1, a positive constant offset)."""
    return (dst << 23) | (base << 18) | (word << 13) | (1 << 9) | (6 << 4) | (1 << 2)


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    words = (load(3, 0x01800104) + load(4, 0x01810000, 1) + load(4, 0x83E70B13) + load(6, 0x95A4F1E0)
             + load(5, 0x01C14000) + [stw(4, 5, 0xE), stw(6, 5, 0xF)]
             + load(7, 0x1FFC)[:1] + [ldw(8, 7, 1)] + load(11, 0x10F0) + [ldw(9, 11, 0), NOP4, ldw(10, 9, 4), B_B3, NOP5])
    words += [0] * (0x3C - len(words)) + [0x00800000]
    image = b"".join(struct.pack(endian + "I", w) for w in words)
    Path(sys.argv[1]).write_bytes(image + bytes(0x100 - len(image)))


if __name__ == "__main__":
    main()
