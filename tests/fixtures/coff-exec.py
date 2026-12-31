#!/usr/bin/env python3
"""Linked TI COFF2 executable (SPRAAO8) for target id 0x0099. Usage: IMAGE [be].

  80000000 _c_int00: B.S1 0x80000020      (call _add)
  80000004           ADDKPC.S2 0x80000008,B3,4
  80000008           B.S2 B3 ; NOP 5
  80000020 _add:     B.S2 B3
  80000024           ADD.L1 A4,A6,A4      (delay slot)
  80000028           NOP 4

The linker's own bounds of the section, .text and etext, are symbols too and must not name functions.
"""

from pathlib import Path
import struct
import sys

BASE, SIZE = 0x80000000, 0x40
B_B3 = 0x362 | (3 << 18)
TEXT = {
    0x00: 0x10 | (0x08 << 7),                         # B.S1 packet+0x20
    0x04: 0x162 | (2 << 16) | (4 << 13) | (3 << 23),  # ADDKPC.S2 packet+8,B3,4
    0x08: B_B3,
    0x0C: 4 << 13,                                    # NOP 5
    0x20: B_B3,
    0x24: 0x18 | (3 << 5) | (4 << 13) | (6 << 18) | (4 << 23),  # ADD.L1 A4,A6,A4
    0x28: 3 << 13,                                    # NOP 4
}
F_RELFLG, F_EXEC, F_LITTLE, F_BIG = 0x1, 0x2, 0x100, 0x200


def build(be):
    e = ">" if be else "<"
    text = bytearray(SIZE)
    for offset, word in TEXT.items():
        struct.pack_into(e + "I", text, offset, word)
    raw = 22 + 28 + 48
    symbols = [(b".text", BASE), (b"_c_int00", BASE), (b"_add", BASE + 0x20), (b"etext", BASE + 0x2C)]
    header = struct.pack(e + "HHIIIHHH", 0xC2, 1, 0, raw + SIZE, len(symbols), 28,
                         F_RELFLG | F_EXEC | (F_BIG if be else F_LITTLE), 0x99)
    optional = struct.pack(e + "HHIIIIII", 0x108, 0, SIZE, 0, 0, BASE, BASE, 0)
    section = b".text\0\0\0" + struct.pack(e + "9I2H", BASE, BASE, SIZE, raw, 0, 0, 0, 0,
                                          0x520, 0, 0)  # STYP_TEXT, 32-byte alignment
    # C_EXT symbols in section 1, no auxiliary entries; then an empty string table.
    table = b"".join(struct.pack(e + "8sIhHBB", name, value, 1, 0, 2, 0) for name, value in symbols)
    return header + optional + section + bytes(text) + table + struct.pack(e + "I", 4)


if __name__ == "__main__":
    Path(sys.argv[1]).write_bytes(build("be" in sys.argv[2:]))
