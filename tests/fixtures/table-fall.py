#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Code that an address table was made over before the code was decoded. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000TableFallTest.java prepare makes two tables of two
pointers each, as Ghidra's Create Address Tables does over undecoded words, then declares f:

  1000 f  MVK.S1 1,A4 ; ADDK.S1 2,A4
  1008    ADDK.S1 0x10,A4 ; ADDK.S1 0x20,A4      a table, which ADDK 2 falls into
  1010    ADDK.S1 0x123,A4 ; B.S2 B3 ; NOP 5    f returns 0x156
  1020    .word 0x1000, 0x1004                   a table behind the return: kept

SPRUFE8B 3.12 (MVK, ADDK, B) for the encodings.
"""

from pathlib import Path
import struct
import sys


def mvk(value, dst):
    """MVK.S1 value,dst."""
    return 0x28 | ((value & 0xFFFF) << 7) | (dst << 23)


def addk(value, dst):
    """ADDK.S1 value,dst."""
    return 0x50 | ((value & 0xFFFF) << 7) | (dst << 23)


WORDS = [mvk(1, 4), addk(2, 4), addk(0x10, 4), addk(0x20, 4), addk(0x123, 4), 0x362 | (3 << 18), 4 << 13, 0,
         0x1000, 0x1004]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(4 * len(WORDS))
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
