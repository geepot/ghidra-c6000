#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A branch whose target operand is held as data, as on a latched branch. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000BranchTargetPointerTest.java prepare declares f, decodes
the run at 0x1020, which nothing reaches, and leaves its branch with a data reference to its target
instead of a flow, as a lifting that latched it does:

  1000 f  B.S2 B3 ; NOP 5
  1020    B.S1 1040 ; NOP 5
  1040    ADDK.S1 0x40,A4 ; B.S2 B3 ; NOP 5     the branch's target: a block, not a callback

SPRUFE8B 3.12 (B, ADDK) for the encodings.
"""

from pathlib import Path
import struct
import sys


def branch(target, at):
    """B.S1 target: a word displacement from the fetch packet."""
    return 0x10 | ((((target - (at & ~0x1F)) >> 2) & 0x1FFFFF) << 7)


B_B3, NOP5 = 0x362 | (3 << 18), 4 << 13
WORDS = {0x1000: B_B3, 0x1004: NOP5, 0x1020: branch(0x1040, 0x1020), 0x1024: NOP5,
         0x1040: 0x50 | (0x40 << 7) | (4 << 23), 0x1044: B_B3, 0x1048: NOP5}


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x60)
    for at, word in WORDS.items():
        struct.pack_into(endian + "I", image, at - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
