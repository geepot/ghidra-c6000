#!/usr/bin/env python3
"""Execute packets whose instructions overwrite each other's inputs. Usage: IMAGE CASES.tsv [be].

Every instruction of a packet reads its registers in E1, before any of them writes, and a
load writes in E5 (SPRUFE8B 3.5, 4.2). Each case starts a 0x40-byte slot from 0x1000 and
ends in "B.S2 B3; NOP 5". Expected values follow those rules by hand; they do not come
from the lifter. Rows: name, address, instructions to step, address reached, input
registers, input words, expected registers, expected words.
"""

from pathlib import Path
import struct
import sys

BASE, SLOT, DATA = 0x1000, 0x40, 0x2000
A, B = 0, 32                       # register numbers: A4 is A + 4, B4 is B + 4
RETURN = [0x362 | 3 << 18, 4 << 13]
NOP5 = 4 << 13
# creg, Table 3-9
A1 = 4 << 29
NOT_A1 = A1 | 1 << 28


def alu(low, src1, src2, dst, guard=0):
    """.L1/.L2 or .S1/.S2 form with src2 from either file (x bit)."""
    side = dst >> 5
    return (guard | (dst & 31) << 23 | (src2 & 31) << 18 | (src1 & 31) << 13
            | ((src2 >> 5) ^ side) << 12 | side << 1 | low)


def mv(src, dst, unit="L", guard=0):          # ADD 0,src,dst
    return addk(0, src, dst, unit, guard)


def addk(k, src, dst, unit="L", guard=0):     # ADD scst5,src2,dst; Figures D-1, F-1
    return alu({"L": 0x02 << 5 | 0x18, "S": 0x06 << 6 | 0x20}[unit], k, src, dst, guard)


def sub(src1, src2, dst):                     # SUB.L src1,src2,dst
    return alu(0x07 << 5 | 0x18, src1, src2, dst)


def mvk(k, dst, guard=0):                     # MVK.S
    return guard | (dst & 31) << 23 | (k & 0xFFFF) << 7 | 0x28 | (dst >> 5) << 1


def memory(op, base, data, mode=1, offset=0, pair=0):
    """.D1 access, *+base[offset] by default; Table C-3."""
    return ((data & 31) << 23 | (base & 31) << 18 | offset << 13 | mode << 9 | pair << 8
            | (base >> 5) << 7 | op << 4 | 0x4 | (data >> 5) << 1)


LDW, STW, STDW, POST_INCREMENT = 6, 7, 4, 11


def packet(*words):
    return [w | 1 for w in words[:-1]] + [words[-1]]


def compact(first, slot_a, slot_b):
    """Fetch packet: one 32-bit word parallel with slot_a; slot_b and NOPs follow."""
    header = 0xE << 28 | 1 << 22                       # word 1 holds two compact instructions
    return [first | 1, slot_a | slot_b << 16, 0, 0, 0, 0, 0, header]


DATA_WORDS = {DATA: 0x11223344, DATA + 4: 0x55667788}
LOAD_A1 = A1 | memory(LDW, A + 8, A + 4)
LOAD_PAIR_A1 = A1 | memory(LDW, A + 8, A + 4, pair=1)       # LDDW *A8,A5:A4
MPY_A1 = A1 | alu(0x19 << 7, A + 5, A + 6, A + 4)           # MPY.M1 A5,A6,A4; Figure E-1
# [A0] MVK.S1 1,A5: Figure G-3, CC=00, ucst1 in bit 13, dst in bits 9-7. NOP: Figure H-6.
MVK_A5_IF_A0 = 1 << 13 | 5 << 7 | 0x866 | 1 << 3
NOP16 = 0x0C6E

# name, code, steps, offset reached, inputs, expected registers, expected memory
CASES = [
    ("swap", packet(mv(B + 4, A + 4), mv(A + 4, B + 4)) + [RETURN[0], sub(A + 4, B + 4, A + 4), 3 << 13],
     2, 8, "A4=7,B4=9", "A4=9,B4=7", ""),
    ("pair-store", packet(mv(A + 6, A + 4), mv(A + 7, A + 5, "S"), memory(STDW, A + 8, A + 4, pair=1)) + RETURN,
     3, 12, "A4=44,A5=55,A6=66,A7=77,A8=2020", "A4=66,A5=77", "2020=44,2024=55"),
    ("guard-true", packet(addk(-1, A + 1, A + 1), mv(A + 6, A + 4, "S", A1)) + RETURN,
     2, 8, "A1=1,A4=4,A6=6", "A1=0,A4=6", ""),
    ("guard-false", packet(addk(1, A + 1, A + 1), mv(A + 6, A + 4, "S", A1)) + RETURN,
     2, 8, "A1=0,A4=4,A6=6", "A1=1,A4=4", ""),
    # A loop's last test: the counter reaches zero, but the branch still sees 1.
    ("branch-guard", packet(addk(-1, A + 1, A + 1), A1 | 8 << 7 | 0x10) + [NOP5, 0, 0, 0, 0, 0] + RETURN,
     2, 0x20, "A1=1", "A1=0", ""),
    # Opposite predicates: only one of the two ever writes A4.
    ("exclusive-first", packet(mv(A + 6, A + 4, "L", A1), addk(1, A + 4, A + 4, "S", NOT_A1)) + RETURN,
     2, 8, "A1=1,A4=4,A6=6", "A4=6", ""),
    ("exclusive-second", packet(mv(A + 6, A + 4, "L", A1), addk(1, A + 4, A + 4, "S", NOT_A1)) + RETURN,
     2, 8, "A1=0,A4=4,A6=6", "A4=5", ""),
    ("base-update", packet(memory(LDW, A + 8, A + 9, POST_INCREMENT, 1), mv(A + 8, A + 10)) + RETURN,
     2, 8, "A8=2000", "A8=2004,A9=11223344,A10=2000", ""),
    ("load-over-default", packet(LOAD_A1, mvk(7, A + 4)) + RETURN,
     2, 8, "A1=1,A4=4,A8=2000", "A4=11223344", ""),
    ("default-kept", packet(LOAD_A1, mvk(7, A + 4)) + RETURN,
     2, 8, "A1=0,A4=4,A8=2000", "A4=7", ""),
    ("default-reads-prior", packet(LOAD_A1, addk(1, A + 4, A + 4)) + RETURN,
     2, 8, "A1=0,A4=4,A8=2000", "A4=5", ""),
    ("load-over-prior", packet(LOAD_A1, addk(1, A + 4, A + 4)) + RETURN,
     2, 8, "A1=1,A4=4,A8=2000", "A4=11223344", ""),
    ("load-alone", packet(memory(LDW, A + 8, A + 4), mvk(7, A + 4)) + RETURN,
     2, 8, "A4=4,A8=2000", "A4=11223344", ""),
    ("default-first", packet(mvk(7, A + 4), LOAD_A1) + RETURN,
     2, 8, "A1=1,A4=4,A8=2000", "A4=11223344", ""),
    # The next packet still reads the default, whether the load runs or not.
    ("late-reader-load", packet(LOAD_A1, mvk(7, A + 4)) + [mv(A + 4, A + 9)] + RETURN,
     3, 12, "A1=1,A4=4,A8=2000", "A4=11223344,A9=7", ""),
    ("late-reader-default", packet(LOAD_A1, mvk(7, A + 4)) + [mv(A + 4, A + 9)] + RETURN,
     3, 12, "A1=0,A4=4,A8=2000", "A4=7,A9=7", ""),
    ("late-reader-alone", packet(memory(LDW, A + 8, A + 4), mvk(7, A + 4)) + [mv(A + 4, A + 9)] + RETURN,
     3, 12, "A4=4,A8=2000", "A4=11223344,A9=7", ""),
    ("late-exclusive-load", packet(LOAD_A1, mvk(7, A + 4, NOT_A1)) + [mv(A + 4, A + 9)] + RETURN,
     3, 12, "A1=1,A4=4,A8=2000", "A4=11223344,A9=4", ""),
    ("late-exclusive-default", packet(LOAD_A1, mvk(7, A + 4, NOT_A1)) + [mv(A + 4, A + 9)] + RETURN,
     3, 12, "A1=0,A4=4,A8=2000", "A4=7,A9=7", ""),
    ("pair-load", packet(LOAD_PAIR_A1, mvk(7, A + 4), addk(1, A + 5, A + 5)) + RETURN,
     3, 12, "A1=1,A4=4,A5=5,A8=2000", "A4=11223344,A5=55667788", ""),
    ("pair-default", packet(LOAD_PAIR_A1, mvk(7, A + 4), addk(1, A + 5, A + 5)) + RETURN,
     3, 12, "A1=0,A4=4,A5=5,A8=2000", "A4=7,A5=6", ""),
    ("pair-half", packet(LOAD_PAIR_A1, mvk(7, A + 5)) + RETURN,
     2, 8, "A1=0,A4=4,A5=5,A8=2000", "A4=4,A5=7", ""),
    # One load per register file: each keeps its own predicate.
    ("two-files", packet(LOAD_A1, NOT_A1 | memory(LDW, B + 8, B + 4), mvk(7, A + 4), mvk(9, B + 4)) + RETURN,
     4, 16, "A1=1,A4=4,B4=4,A8=2000,B8=2004", "A4=11223344,B4=9", ""),
    # The load's predicate is what it was before the packet.
    ("predicate-written", packet(addk(-1, A + 1, A + 1), LOAD_A1, mvk(7, A + 4)) + RETURN,
     3, 12, "A1=1,A4=4,A8=2000", "A1=0,A4=11223344", ""),
    ("predicate-set", packet(LOAD_A1, addk(1, A + 1, A + 1), mvk(7, A + 4)) + RETURN,
     3, 12, "A1=0,A4=4,A8=2000", "A1=1,A4=7", ""),
    ("product-over-default", packet(MPY_A1, mvk(7, A + 4)) + RETURN,
     2, 8, "A1=1,A4=4,A5=3,A6=5", "A4=f", ""),
    ("default-over-product", packet(MPY_A1, mvk(7, A + 4)) + RETURN,
     2, 8, "A1=0,A4=4,A5=3,A6=5", "A4=7", ""),
    # Three writers of a rotation, and a packet that crosses a fetch-packet boundary.
    ("rotate", packet(mv(A + 5, A + 4), mv(A + 6, A + 5, "S"), mv(A + 4, B + 6)) + RETURN,
     3, 12, "A4=4,A5=5,A6=6", "A4=5,A5=6,B6=4", ""),
    ("fetch-boundary", [mvk(i, A + 16 + i) for i in range(7)] + packet(mv(B + 4, A + 4), mv(A + 4, B + 4)) + RETURN,
     9, 36, "A4=7,B4=9", "A4=9,B4=7", ""),
    ("compact-guard", compact(addk(-1, A + 0, A + 0), MVK_A5_IF_A0, NOP16) + RETURN,
     2, 6, "A0=1,A5=5", "A0=0,A5=1", ""),
]


def build(be, cases=CASES):
    image = bytearray(DATA + 0x40 - BASE)
    rows = []
    for index, (name, code, steps, reached, inputs, registers, words) in enumerate(cases):
        at = index * SLOT
        assert len(code) * 4 <= SLOT, name
        struct.pack_into(f"{'>' if be else '<'}{len(code)}I", image, at, *code)
        if be and name == "pair-store":            # the odd register is the high word
            words = "2020=55,2024=44"
        if be and name == "pair-load":
            registers = "A4=55667788,A5=11223344"
        given = ",".join(f"{a:x}={v:x}" for a, v in DATA_WORDS.items())
        rows.append([name, f"{BASE + at:x}", str(steps), f"{BASE + at + reached:x}",
                     inputs, given, registers, words or "-"])
    return bytes(image), rows


if __name__ == "__main__":
    image, rows = build("be" in sys.argv[3:])
    Path(sys.argv[1]).write_bytes(image)
    Path(sys.argv[2]).write_text("".join("\t".join(row) + "\n" for row in rows))
