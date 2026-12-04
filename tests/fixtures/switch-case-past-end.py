#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A switch whose first case lies past another function and jumps back into its own. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis and 0x1040 as the entry. The dispatch is jump-table.py's first
shape (SPRUFE8B 3.12 MVK, MVKH, CMPLTU, LDW, B; 3.5, 4.2.6); the other words are hand-made from the
B, MVK and NOP opcode diagrams. No compiler output; every word issues alone (p-bit 0). The code
is packed so that nothing runs on into a routine.

  1000 f:     MVK/MVKH 0x1100,B5 ; CMPLTU 2,B4,B0
              [B0] B 1020 (default) ; [!B0] LDW *+B5[B4],B4 ; NOP 4
              B B4 (dispatch, at 1018) ; NOP 5
  1020        B B3 ; NOP 5                        f's return: the default, cases 1 and 2
  1028 g:     B B3 ; NOP 5                        another function, which a word names
  1030 case:  MVK 1,B5 ; B 1008 ; NOP 5           case 0, past g: back into f, before the dispatch
  1040 main:  B B3 ; NOP 5                        the entry; it names nothing
  1100        table: 1030 1020 1020
  1200        the words 1028 (g) and 1000 (f)

f is known only from a pointer in data, at a higher address than the table. C6000 Code Pointers
reads words in address order, so the table's first word makes the case a function before f is
one, and that function's body runs on through f's dispatch. Once f is found, C6000 Jump Tables recovers its table, adds the
dispatch's references in table order and writes an override, which labels each case in f's
namespace; Unowned Code gives the case's function back to its switch, and the refit puts the
case into f's body. That body change runs Ghidra's Shared Return Calls on f: assuming contiguous
functions, it reads the dispatch's first flow (case 0) past the start of g as a tail call and
asks for a function there. CreateFunctionCmd cuts the case out of f, then cannot make a function
whose symbol is f's case label.

Known-bad (b03004b): the refit gives the case back to f on every pass and the cut takes it again,
so analysis never ends.
"""

from pathlib import Path
import struct
import sys


def mvk(cst, reg):
    return 0x2A | ((cst & 0xFFFF) << 7) | (reg << 23)


def mvkh(cst, reg):
    return 0x6A | ((cst & 0xFFFF) << 7) | (reg << 23)


def nop(count):
    return (count - 1) << 13


def b_s1(at, target):
    """B.S1 to target, relative to the fetch packet holding at."""
    return 0x10 | ((((target - (at & ~31)) >> 2) & 0x1FFFFF) << 7)


def cmpltu(cst, src, dst):
    """CMPLTU.L2 cst,src,dst: dst = cst < src."""
    return (0x0014EBDA & ~(0x1F << 13) & ~(0x1F << 18) & ~(0x1F << 23)) | (cst << 13) | (src << 18) | (dst << 23)


B_B3 = 0x362 | (3 << 18)
B_B4 = 0x362 | (4 << 18)
LDW = 0x02148AE6                            # LDW.D2T2 *+B5[B4],B4
B0, NOT_B0 = 0x20000000, 0x30000000

WORDS = {
    0x1000: mvk(0x1100, 5), 0x1004: mvkh(0, 5), 0x1008: cmpltu(2, 4, 0),
    0x100C: B0 | b_s1(0x100C, 0x1020), 0x1010: NOT_B0 | LDW, 0x1014: nop(4),
    0x1018: B_B4, 0x101C: nop(5),
    0x1020: B_B3, 0x1024: nop(5),
    0x1028: B_B3, 0x102C: nop(5),
    0x1030: mvk(1, 5), 0x1034: b_s1(0x1034, 0x1008), 0x1038: nop(5),
    0x1040: B_B3, 0x1044: nop(5),
    0x1100: 0x1030, 0x1104: 0x1020, 0x1108: 0x1020,
    0x1200: 0x1028, 0x1204: 0x1000,
}


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(0x400)
    for address, word in WORDS.items():
        struct.pack_into(endian + "I", image, address - 0x1000, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
