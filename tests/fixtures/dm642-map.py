#!/usr/bin/env python3
"""DM642 peripheral map: a register write and the store-then-poll idiom (SPRS200N Table 2-2).

Usage: IMAGE [be]. The image loads at 0x1000 and starts there.

    EMIFA_GBLCTL = 0xa20a0;              // MVK/MVKH build 0x01800000, STW
    L2WBINV = 1;                         // store 1 ...
    do { b1 = L2WBINV; } while (b1);     // ... and wait for the hardware to clear it
    B B1                                 // jump to the address in B1

If L2WBINV were ordinary RAM the decompiler would see the loop read back the 1 it just
stored and turn the wait into an endless loop.
"""

import struct
import sys
from pathlib import Path

BASE = 0x1000
A, B = 0, 1  # register file


def mvk(dst, side, value):
    """MVK .S1/.S2 cst16, dst: SPRUFE8B MVK, opcode 0x0a."""
    return (dst << 23) | ((value & 0xffff) << 7) | (0x0a << 2) | (side << 1)


def mvkh(dst, side, value):
    """MVKH .S1/.S2 cst16, dst: the upper 16 bits (assembled as MVKLH from a 16-bit constant)."""
    return (dst << 23) | ((value & 0xffff) << 7) | (0x1a << 2) | (side << 1)


def stw(src, base):
    """STW .D1 src, *+A<base>[0]"""
    return (src << 23) | (base << 18) | 0x276


def ldw(dst, base):
    """LDW .D1 *+A<base>[0], dst"""
    return (dst << 23) | (base << 18) | 0x266


def nop(count):
    return (count - 1) << 13


def branch(creg, at, target):
    """[creg] B .S2 target: 21-bit word displacement from the fetch packet that holds the branch."""
    disp = (target - (at & ~31)) >> 2
    return (creg << 29) | ((disp & 0x1fffff) << 7) | (0x04 << 2) | (1 << 1)


B_REGISTER_B1 = 0x00040362  # B .S2 B1


def program():
    words = [
        mvk(4, 0, 0x0000), mvkh(4, 0, 0x0180),       # A4 = 0x01800000  EMIFA_GBLCTL
        mvk(4, 1, 0x20a0), mvkh(4, 1, 0x000a),       # B4 = 0x000a20a0
        stw(4, 4), nop(5),                            # EMIFA_GBLCTL = B4
        mvk(2, 0, 0x5004), mvkh(2, 0, 0x0184),       # A2 = 0x01845004  L2WBINV
        mvk(4, 1, 1), mvkh(4, 1, 0),                 # B4 = 1
        nop(5), stw(4, 2), nop(5),                    # L2WBINV = 1
    ]
    loop = BASE + 4 * len(words)
    words += [ldw(1, 2), nop(5)]                      # B1 = L2WBINV
    words += [branch(0b010, BASE + 4 * len(words), loop), nop(5)]  # [B1] B loop
    words += [B_REGISTER_B1, nop(5)]                  # B B1
    return words


def main():
    endian = ">" if len(sys.argv) > 2 and sys.argv[2] == "be" else "<"
    image = Path(sys.argv[1])
    image.parent.mkdir(parents=True, exist_ok=True)
    words = program()
    image.write_bytes(struct.pack(endian + "%dI" % len(words), *words))


if __name__ == "__main__":
    main()
