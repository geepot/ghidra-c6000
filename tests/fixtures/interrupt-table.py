#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An interrupt service table found from the code that sets ISTP. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry. Words are TI cl6x 8.3.15 output
(-mv6740 --no_compress) for the instructions listed, as dis6x prints them; the MVK constants
carry their linked addresses.

  1000 reset   MVC PCE1,B0 ; MVC B0,ISTP ; B B3 ; NOP 5     ISTP = this fetch packet
  1020..11e0   fifteen more vectors, each B B3 ; NOP 5, but
  1080 INT4    MVK 0x1200,B0 ; MVKH 0,B0 ; B B0 ; NOP 5     to its handler
  10a0 INT5    MVK 0x1300,B0 ; MVKH 0,B0 ; B B0 ; NOP 5
  1200 handler B B3 ; NOP 5
  1300 other   MVK 0x1400,B0 ; MVC B0,ISTP ; B B3 ; NOP 5   Known-bad: ISTP from a constant
               whose 512 bytes are not all loaded and free (code at 1400, the image ends at
               1440): what a table copied there at run time would replace. No vectors at 1400
  1400, 1420   B B3 ; NOP 5 each. The constant names 1400, which C6000 Code Pointers may
               make a function as it does any routine a constant names; 1420 is named by nothing
"""

from pathlib import Path
import struct
import sys

MVC_PCE1_B0, MVC_B0_ISTP, B_B3, B_B0, NOP5, MVKH0_B0 = 0x004003E2, 0x028003A2, 0x000C0362, 0x00000362, 0x00008000, 0x0000006A


def mvk_b0(value):
    return (value << 7) | 0x2A


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x440)

    def put(address, *words):
        for k, word in enumerate(words):
            struct.pack_into(endian + "I", image, address - 0x1000 + 4 * k, word)

    put(0x1000, MVC_PCE1_B0, MVC_B0_ISTP, B_B3, NOP5)
    for k in range(1, 16):
        put(0x1000 + 0x20 * k, B_B3, NOP5)
    put(0x1080, mvk_b0(0x1200), MVKH0_B0, B_B0, NOP5)
    put(0x10A0, mvk_b0(0x1300), MVKH0_B0, B_B0, NOP5)
    put(0x1200, B_B3, NOP5)
    put(0x1300, mvk_b0(0x1400), MVC_B0_ISTP, B_B3, NOP5)
    put(0x1400, B_B3, NOP5)
    put(0x1420, B_B3, NOP5)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
