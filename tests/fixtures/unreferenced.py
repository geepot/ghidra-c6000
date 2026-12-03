#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Code that nothing calls, jumps to or names. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000UnreferencedTest.java prepare marks 0x1000 an entry
and, given "on", enables C6000 Unreferenced Functions. Words are TI cl6x 8.3.15 output
(-mv6740 --no_compress), as in entry-call.py:

  1000 main    B B3 ; ADD A4,B4,A4 ; NOP 4
  100c other   B B3 ; ADD A4,B4,A4 ; NOP 4    decoded on the way past main's last delay
                                              slot, and named by nothing

Off (the default): other is no function and gets a C6000 Unowned Code note. On: it is a
function, tagged C6000_UNREFERENCED and bookmarked as a guess.
"""

from pathlib import Path
import struct
import sys

WORDS = {0x1000: 0x000C0362, 0x1004: 0x02109078, 0x1008: 0x00006000,
         0x100C: 0x000C0362, 0x1010: 0x02109078, 0x1014: 0x00006000}


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x40)
    for address, word in WORDS.items():
        struct.pack_into(endian + "I", image, address - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
