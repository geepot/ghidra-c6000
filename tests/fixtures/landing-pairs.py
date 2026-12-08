#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""An instruction two latched branches land behind. Usage: OUTPUT [be].

Load at 0x1000 without analysis; C6000LandingPairsTest.java gives the first instruction every
pair of landings (c_land1, c_land2) in turn and decompiles it. Words are TI cl6x 8.3.15 output
(-mv6740 --no_compress), as in entry-call.py:

  1000   ADD A4,B4,A4     the instruction the landings follow
  1004   B B3 ; NOP 5
  1010   B B3 ; NOP 5     where a landing with a displacement goes
"""

from pathlib import Path
import struct
import sys

WORDS = [0x02109078, 0x000C0362, 0x00008000, 0, 0x000C0362, 0x00008000, 0, 0]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    Path(sys.argv[1]).write_bytes(struct.pack((">" if len(sys.argv) == 3 else "<") + "8I", *WORDS))


if __name__ == "__main__":
    main()
