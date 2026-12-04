#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A callback that starts where a return lands, with a fetch packet header in the return's delay
slots. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1080 as the entry. Hand-made from the opcode diagrams of
SPRUFE8B (B, BNOP, MVK, NOP) and its fetch packet header (3.10: a header with no compact words);
no compiler output. Every word issues alone (p-bit 0).

  1080 f:     B B3 ; NOP 5                       the entry; the listing runs on past its window
  1088 stub:  MVK 1,B5 ; MVK 1,B5 ; MVK 1,B5     code no function owns, decoded only by that run-on
  1094        BNOP B3,2                          issues in cycle c, two NOP cycles
  1098        MVK 1,B5                           cycle c+3, the first delay slot
  109c        fetch packet header                issues nothing (SPRUFE8B 3.10)
  10a0        MVK 1,B5                           cycle c+4
  10a4        MVK 1,B5                           cycle c+5, the last delay slot
  10a8 cb:    B B3 ; NOP 5                       cycle c+6: the return has landed; nothing runs on
                                                 into cb, which a data word names
  1200        the word 10a8

Known-bad: counted as a cycle, the header makes cb seem to issue at c+7, inside the window, so
the stub seems to run on into it and cb is not made a function.
"""

from pathlib import Path
import struct
import sys

B_B3, NOP5 = 0x000C0362, 0x00008000
BNOP_B3_2 = 0x008C0362 | (2 << 13)
MVK_B5 = 0x2A | (1 << 7) | (5 << 23)
HEADER = 0xE0000000


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x400)
    words = {0x1080: B_B3, 0x1084: NOP5, 0x1088: MVK_B5, 0x108C: MVK_B5, 0x1090: MVK_B5,
             0x1094: BNOP_B3_2, 0x1098: MVK_B5, 0x109C: HEADER, 0x10A0: MVK_B5, 0x10A4: MVK_B5,
             0x10A8: B_B3, 0x10AC: NOP5, 0x1200: 0x10A8}
    for address, word in words.items():
        struct.pack_into(endian + "I", image, address - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
