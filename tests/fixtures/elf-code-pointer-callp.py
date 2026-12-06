#!/usr/bin/env python3
"""C6000 ELF, loaded high, whose one function takes the address of a callback in two halves, the high
half put together in the execute packet of a call, as compiled code on a real image does.
Usage: IMAGE [be].

  80008000 f:  MVK.S1 cb,A6 ; CALLP.S2 g,B3 || MVKH.S1 cb,A6 ; B.S2 B3 ; NOP 5
  80008040 g:  B.S2 B3 ; NOP 5
  80008080 cb: B.S2 B3 ; NOP 5     (no symbol: named only by the address f puts together in A6)

An instruction in parallel with a call runs in the call's own cycle, before the callee (SPRUFE8B 3.8,
execute packets; SPRUFE8B 4.2.5): A6 is cb's address when g starts, and the callee's freedom to change
A6 (SPRAB89 3.2) only begins after the packet. So C6000 Code Pointers joins MVK and MVKH on A6 and makes cb
a function. The low half (0x8080) alone is no address in the image, so no scalar reference names cb.
"""

from pathlib import Path
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("elf_local_label", Path(__file__).with_name("elf-local-label.py"))
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)
elf.BASE = BASE = 0x80008000

B_B3, NOP5 = elf.B_B3, elf.NOP5
G, CB = BASE + 0x40, BASE + 0x80


def mvk(value, dst):
    """MVK.S1 value,dst: the low 16 bits, sign-extended (SPRUFE8B 3.12 MVK)."""
    return 0x28 | ((value & 0xFFFF) << 7) | (dst << 23)


def mvkh(value, dst):
    """MVKH.S1 value,dst: the high 16 bits (SPRUFE8B 3.12 MVKH/MVKLH)."""
    return 0x68 | (((value >> 16) & 0xFFFF) << 7) | (dst << 23)


def callp(target, at, parallel):
    """CALLP.S2 target,B3 (SPRUFE8B 3.12 CALLP): creg/z 0001, a word displacement from the fetch packet."""
    return 0x10000000 | ((((target - (at & ~0x1F)) >> 2) & 0x1FFFFF) << 7) | 0x12 | int(parallel)


TEXT = {
    BASE: mvk(CB, 6), BASE + 4: callp(G, BASE + 4, True), BASE + 8: mvkh(CB, 6), BASE + 12: B_B3, BASE + 16: NOP5,
    G: B_B3, G + 4: NOP5,
    CB: B_B3, CB + 4: NOP5,
}
SIZE = 0xA0
SYMS = [("f", BASE, 1, 0), ("g", G, 1, 0)]

if __name__ == "__main__":
    Path(sys.argv[1]).write_bytes(elf.build(len(sys.argv) > 2 and sys.argv[2] == "be", TEXT, SYMS, SIZE))
