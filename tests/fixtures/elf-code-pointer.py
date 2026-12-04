#!/usr/bin/env python3
"""C6000 ELF, loaded high, whose one function takes the address of a callback in two halves with the
other register of the pair written between them, as compiled code on a real image does.
Usage: IMAGE [be].

  80001000 f:  MVKL.S2 cb,B5 ; MVK.S2 0x40,B4 ; MVKH.S2 cb,B5 ; B.S2 B3 ; NOP 5
  80001040 cb: B.S2 B3 ; NOP 5     (no symbol: named only by the address f puts together in B5)

B4 is the other half of the pair B5:B4 (SPRUFE8B 2.2, Table 2-1): writing it leaves B5's low half as it was, so C6000 Code
Pointers still joins MVKL and MVKH on B5 and makes cb a function. The low half alone is no address
in the image, so no scalar reference names cb.
"""

from pathlib import Path
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("elf_local_label", Path(__file__).with_name("elf-local-label.py"))
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)
elf.BASE = BASE = 0x80001000

B_B3, NOP5 = elf.B_B3, elf.NOP5
CB = BASE + 0x40


def mvk(value, dst):
    """MVK.S2 (MVKL) value,dst: the low 16 bits (SPRUFE8B 3.12 MVKL)."""
    return 0x2A | ((value & 0xFFFF) << 7) | (dst << 23)


def mvkh(value, dst):
    """MVKH.S2 value,dst: the high 16 bits (SPRUFE8B 3.12 MVKH/MVKLH)."""
    return 0x6A | (((value >> 16) & 0xFFFF) << 7) | (dst << 23)


TEXT = {
    BASE: mvk(CB, 5), BASE + 4: mvk(0x40, 4), BASE + 8: mvkh(CB, 5), BASE + 12: B_B3, BASE + 16: NOP5,
    CB: B_B3, CB + 4: NOP5,
}
SIZE = 0x60
SYMS = [("f", BASE, 1, 0)]

if __name__ == "__main__":
    Path(sys.argv[1]).write_bytes(elf.build(len(sys.argv) > 2 and sys.argv[2] == "be", TEXT, SYMS, SIZE))
