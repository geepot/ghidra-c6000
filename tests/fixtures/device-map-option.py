#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The C6742 map by option, with no evidence in the code. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1000 as the entry; C6000DeviceMapTest.java prepare
sets "Device memory map" to C6742 and "EMIFA CS4" to Memory. B and NOP from SPRUFE8B. No
compiler output.

  1000 main   B B3 ; NOP 5

The C6742's map (SPRS587F): L2 RAM of 64K, SPI1 at 01F0 E000h, no SPI0, MMC/SD0, UART1 or
McBSP0; EMIFA CS4 as memory (not volatile), no other async window; and the megamodule.
"""

from pathlib import Path
import struct
import sys

B_B3, NOP5 = 0x000C0362, 0x00008000


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = b"".join(struct.pack(endian + "I", w) for w in [B_B3, NOP5])
    Path(sys.argv[1]).write_bytes(image + bytes(0x100 - len(image)))


if __name__ == "__main__":
    main()
