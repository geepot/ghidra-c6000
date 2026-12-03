#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""TI COFF initialisation records (cinit) in a raw image. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. Hand-made from the format SPRU186
gives ("Initialization tables": a size in bytes, the variable's address, that many bytes,
each record on an eight-byte boundary, a zero size last) and SPRUFE8B's B and NOP; no compiler
output.

  1000 main, 1020 cb, 1040 cb2: each B B3 ; NOP 5

  1100 decoy   four records and an end, two of them for the same address. Known-bad:
               variables that overlap are no variables, and the list is not taken.
  1180 decoy   four records and an end, with a byte that is not zero in the padding behind
               the three-byte one. Known-bad the same way.

  1200 cinit   (8, 2000): the word 1020, 10 11 12 13      beyond the image
               (3, 2010): 1 2 3                           padded to the boundary
               (4, 1300): the word 1040                   zeros in the image
               (16, 2020): sixteen bytes 20..2f
               0
"""

from pathlib import Path
import struct
import sys

B_B3, NOP5 = 0x000C0362, 0x00008000


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    word = lambda value: struct.pack(endian + "I", value)
    image = bytearray(0x400)

    def put(address, data):
        image[address - 0x1000:address - 0x1000 + len(data)] = data

    def records(address, items, filler=0):
        for run, data in items:
            put(address, word(len(data)) + word(run) + data)
            end = address + 8 + len(data)
            address = (end + 7) & ~7
            put(end, bytes([filler]) * (address - end))
        put(address, word(0))

    for address in (0x1000, 0x1020, 0x1040):
        put(address, word(B_B3) + word(NOP5))
    records(0x1100, [(0x3000, b"\x01\x02\x03\x04"), (0x3010, b"\x05\x06\x07\x08"),
                     (0x3000, b"\x09\x0a\x0b\x0c"), (0x3020, b"\x0d\x0e\x0f\x10")])
    records(0x1180, [(0x3100, b"\x01\x02\x03\x04"), (0x3110, b"\x05\x06\x07"),
                     (0x3120, b"\x09\x0a\x0b\x0c"), (0x3130, b"\x0d\x0e\x0f\x10")], filler=0x5A)
    records(0x1200, [(0x2000, word(0x1020) + bytes([0x10, 0x11, 0x12, 0x13])), (0x2010, bytes([1, 2, 3])),
                     (0x1300, word(0x1040)), (0x2020, bytes(range(0x20, 0x30)))])
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
