#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A conditional compact branch whose packet ends with a 32-bit slot, and the instruction after it.
Usage: IMAGE [be].

Load at 0x1000 with entry 0x1000 and auto-analysis. Words from the opcode maps (SPRUFE8B 3.10.2
and Figure 3-5 for the header, F.4 for the 16-bit forms; BNOP p.155, LDW p.345, MV p.375, MVK
p.381, NOP p.388), checked against GNU objdump; no firmware bytes:

  1000  NOP 2                          (16-bit)
  1002  [!A0] BNOP.S1 1044,5           (16-bit)
  1004  || [A0] LDW.D1T1 *+A11(4),A3   its window: one 32-bit slot, 4 bytes
  1008  MV.L1 A14,A4                   (16-bit) the fall-through: the next execute packet
  100a  || MV.S1 A12,A6                (16-bit)
  100c  || MVK.S2 2,B4
  1010  LDW.D1T2 *+A3[A10],B4
  1014  NOP
  1018  NOP
  101c  fetch packet header: words 0 and 2 compact
  1020  B.S2 B3 ; NOP 5 (BNOP)         the fall-through path returns
  1044  B.S2 B3 ; NOP 5 (BNOP)         the taken path returns

Ghidra counts a window's slots by re-parsing them with the branch's context (Ghidra #10242):
after a compact branch the 32-bit slot counts as two, so the disassembler takes 1008 into the
window too and leaves it undecoded (little-endian; big-endian the generic count reads 0 here, see
docs/limitations.md, and 1008 decodes anyway). C6000CompactWindowFollowTest.java checks that 1008 is
decoded, is the branch's fall-through and lies in the function.
"""

from pathlib import Path
import struct
import sys
import compact_order

compact_order.big_endian_on_exit()

RETURN = 0x008CA362  # BNOP.S2 B3,5
COMPACT = (0x1000, 0x1008)  # words whose two halves are 16-bit slots, first slot in the low half

WORDS = {
    0x1000: 0xA8BA2C6E,  # [!A0] BNOP.S1 +0x44,5 (hi) ; NOP 2 (lo)
    0x1004: 0xC1AC2264,  # [A0] LDW.D1T1 *+A11(4),A3
    0x1008: 0xC60E8706,  # MV.S1 A12,A6 (hi) ; MV.L1 A14,A4 (lo)
    0x100C: 0x0200012A,  # MVK.S2 2,B4
    0x1010: 0x020D4A66,  # LDW.D1T2 *+A3[A10],B4
    0x1014: 0x00000000,
    0x1018: 0x00000000,
    0x101C: 0xE0A08032,  # header: words 0 and 2 compact, p-bits a2|a4 and a8|aa|ac
    0x1020: RETURN,
    0x1044: RETURN,
}


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x60)
    for address, word in WORDS.items():
        if address in COMPACT:  # slots in execution order, one halfword per address (compact_order)
            struct.pack_into(endian + "HH", image, address - 0x1000, word & 0xFFFF, word >> 16)
        else:
            struct.pack_into(endian + "I", image, address - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
