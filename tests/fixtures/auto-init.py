#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""TI EABI auto-initialisation tables in a raw image. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. Hand-made from the formats
SPRU186 gives ("Automatic initialization of variables", "RLE", "LZSS") and the opcode
diagrams of SPRUFE8B (B, NOP); no compiler output.

  1000 main, 1020 1040 1060 1080 the four handlers, 10a0 cb, 10c0 cb2: each B B3 ; NOP 5

  1100 decoy   a load image (run-length, ends at 1108), a handler table at 1120 and a
               one-record copy table at 1130. Known-bad: its load image ends 24 bytes
               before the next thing, so no format fits and the tables are not taken.

  1140 look-alike  a load image that fits (ends at 1148), a table of two addresses at 1148 and
               a one-record copy table at 1150. Known-bad: the addresses are of words that are
               no instruction (13e0), so they are no handlers and the tables are not taken.

  1180 A  index 0, run-length  -> 1300 (zeros in the image): the word 10a0, 0x55 twenty times, 1 2 3
  1190 B  index 1, LZSS        -> 2000 (no memory there):    "abcabcabcabcXYZ"
  119c C  index 2, copy        -> 2040:                      the word 10c0, 10 11 12 13
  11ac D  index 3, zero fill   -> 2080:                      sixteen zero bytes
  11b4 handler table: 1020 1040 1060 1080
  11c4 copy table: (1180,1300) (1190,2000) (119c,2040) (11ac,2080)
"""

from pathlib import Path
import struct
import sys

B_B3, NOP5 = 0x000C0362, 0x00008000
CODE = (0x1000, 0x1020, 0x1040, 0x1060, 0x1080, 0x10A0, 0x10C0)


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    word = lambda value: struct.pack(endian + "I", value)
    image = bytearray(0x400)

    def put(address, data):
        image[address - 0x1000:address - 0x1000 + len(data)] = data

    for address in CODE:
        put(address, word(B_B3) + word(NOP5))
    # The decoy: delimiter aa, two literals, end; then nothing for 24 bytes.
    put(0x1100, bytes([0, 0xAA, 0x11, 0x22, 0xAA, 0, 0, 0]))
    put(0x1120, word(0x1020) + word(0x1040))
    put(0x1130, word(0x1100) + word(0x3000))
    # The look-alike: a load image that ends at its handler table, and handlers that are no code.
    put(0x1140, bytes([0, 0xAA, 0x11, 0x22, 0xAA, 0, 0, 0]))
    put(0x1148, word(0x13E0) + word(0x13E4))
    put(0x1150, word(0x1140) + word(0x3100))
    put(0x13E0, word(0xFFFFFFFE) + word(0xFFFFFFFE))
    # A: delimiter aa; aa 14 55 is twenty 55s; aa 00 00 00 ends.
    put(0x1180, bytes([0, 0xAA]) + word(0x10A0) + bytes([0xAA, 20, 0x55, 1, 2, 3, 0xAA, 0, 0, 0]))
    # B: flags 77 = a b c, copy, X Y Z, end; 00 26 is nine bytes from three back; ff f0 ends.
    put(0x1190, bytes([1, 0x77]) + b"abc" + bytes([0x00, 0x26]) + b"XYZ" + bytes([0xFF, 0xF0]))
    put(0x119C, bytes([2, 0, 0, 0]) + word(8) + word(0x10C0) + bytes([0x10, 0x11, 0x12, 0x13]))
    put(0x11AC, bytes([3, 0, 0, 0]) + word(16))
    put(0x11B4, b"".join(word(a) for a in (0x1020, 0x1040, 0x1060, 0x1080)))
    put(0x11C4, b"".join(word(a) for a in (0x1180, 0x1300, 0x1190, 0x2000, 0x119C, 0x2040, 0x11AC, 0x2080)))
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
