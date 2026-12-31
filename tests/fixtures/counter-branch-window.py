#!/usr/bin/env python3
"""Execute the delay slots of BDEC and BPOS. Usage: IMAGE CASES.tsv [be].

Both test the signed counter and the predicate in E1, and BDEC counts down only if it
branches; five more cycles then run whether it does or not (SPRUFE8B 3.12 BDEC, BPOS and
4.2.6). Slots, rows and encoders are those of parallel-inputs.py. Rows with no steps are
decompiled instead.
"""

from pathlib import Path
import runpy
import sys

shared = runpy.run_path(str(Path(__file__).with_name("parallel-inputs.py")))
A, A1, RETURN, NOP5, POST = (shared[name] for name in ("A", "A1", "RETURN", "NOP5", "POST_INCREMENT"))
mv, addk, sub, mvk, memory, packet, alu, LDW, DATA = (shared[name] for name in (
    "mv", "addk", "sub", "mvk", "memory", "packet", "alu", "LDW", "DATA"))
BDEC, BPOS = 0x1020, 0x20


def counted(low, counter, guard=0, offset=0x20):   # .S1, from the fetch packet's start
    return guard | counter << 23 | offset >> 2 << 13 | low


def nop(cycles):
    return cycles - 1 << 13


def add(src1, src2, dst):
    return alu(0x03 << 5 | 0x18, src1, src2, dst)


def window(branch, tail=()):
    """The branch, five delay cycles that copy A7 and count in A6, then its target at 0x20."""
    return [branch, mv(A + 7, A + 5), addk(1, A + 6, A + 6), nop(3), *(tail or [0] * 4)] + RETURN


COUNTS = "A5=55,A6=66"
# name, code, steps, offset reached, inputs, expected registers
CASES = [
    ("bdec-taken", window(counted(BDEC, 7)), 1, 0x20, COUNTS + ",A7=3", "A7=2,A5=2,A6=67"),
    ("bdec-zero", window(counted(BDEC, 7)), 1, 0x20, COUNTS + ",A7=0", "A7=ffffffff,A5=ffffffff,A6=67"),
    ("bdec-negative", window(counted(BDEC, 7)), 1, 0x10, COUNTS + ",A7=ffffffff", "A7=ffffffff,A5=ffffffff,A6=67"),
    ("bdec-guard-true", window(counted(BDEC, 7, A1)), 1, 0x20, COUNTS + ",A7=3,A1=1", "A7=2,A5=2,A6=67"),
    ("bdec-guard-false", window(counted(BDEC, 7, A1)), 1, 0x10, COUNTS + ",A7=3,A1=0", "A7=3,A5=3,A6=67"),
    ("bpos-taken", window(counted(BPOS, 7)), 1, 0x20, COUNTS + ",A7=3", "A7=3,A5=3,A6=67"),
    ("bpos-negative", window(counted(BPOS, 7)), 1, 0x10, COUNTS + ",A7=80000000", "A7=80000000,A5=80000000,A6=67"),
    # Every path runs the slots, and a parallel reader sees the counter before BDEC writes it.
    ("parallel-counter", packet(counted(BDEC, 4), mv(A + 4, A + 5)) + [NOP5, 0, 0, 0, 0, 0,
                         RETURN[0], sub(A + 5, A + 4, A + 4), nop(4)],
     0, 0, "A4=3", "A4=3"),
    # for (i = n; ; i--) { sum += *p++; if (i < 0) break; } with the sum in the delay slots.
    ("sum-loop", [mvk(0, A + 8), 0, 0, 0, 0, 0, 0, 0,
                  memory(LDW, A + 4, A + 5, POST, 1), counted(BDEC, 6, offset=0), nop(3), add(A + 5, A + 8, A + 8), 0,
                  RETURN[0], mv(A + 8, A + 4), nop(4)],
     0, 0, f"A4={DATA:x}", f"A4={DATA:x}"),
    # BDEC falls through where its counter is negative, whatever the missing predicate says: the load in its
    # last slot is then the result, not one held for the reader at the target as the load before the loop is.
    ("late-load", [nop(9), memory(LDW, A + 4, A + 5), mv(A + 5, A + 7), nop(9), nop(1), counted(BDEC, 8, offset=8),
                   nop(4), memory(LDW, A + 6, A + 5), nop(4), RETURN[0], mv(A + 5, A + 4), nop(4)],
     0, 0, f"A4={DATA:x}", f"A4={DATA:x}"),
    # The result is 1 where A1 is zero: the loop sets it again, but the way out reads it.
    ("kept-guard", [mvk(1, A + 4), A1 | mvk(7, A + 4), counted(BDEC, 8, offset=0), NOP5, *RETURN],
     0, 0, "A4=3", "A4=3"),
    ("kept-guard-slot", [mvk(1, A + 4), counted(BDEC, 8, offset=0), A1 | mvk(7, A + 4), nop(4), *RETURN],
     0, 0, "A4=3", "A4=3"),
]


if __name__ == "__main__":
    image, rows = shared["build"]("be" in sys.argv[3:], [case + ("",) for case in CASES])
    Path(sys.argv[1]).write_bytes(image)
    Path(sys.argv[2]).write_text("".join("\t".join(row) + "\n" for row in rows))
