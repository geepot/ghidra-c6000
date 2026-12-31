#!/usr/bin/env python3
"""Generate size-aware .D-unit memory operands for c6000_memory.sinc.

The addressing modes and offset scaling follow SPRUFE8B sections 3.9.2-3.9.3
and Table C-3. The CircM subtable applies AMR only to the eligible base
registers A4-A7/B4-B7.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data/languages/c6000_memory.sinc"
lines = [
    "# GENERATED FILE - tools/gen_memory.py; edit the generator, not this file.",
    "# .D-unit addressing modes and scaled offsets (SPRUFE8B section 3.9.3).",
    "",
    'BaseLong: "B14" is i7=0 { export B14; }',
    'BaseLong: "B15" is i7=1 { export B15; }',
    "",
]

# Doubleword memory instructions name an even/odd register pair.  Export its
# overlapping 64-bit register, preserving the even register as the low half.
for side, file in ((0, "A"), (1, "B")):
    for pair in range(16):
        even = pair * 2
        label = f'"{file}{even + 1}:{file}{even}"'
        for role in ("DstPair", "StoreSrcPair"):
            lines.append(
                f'{role}: {label} is pair_index={pair} & i23=0 & i1={side} '
                f'{{ export {file}{even + 1}_{file}{even}; }}'
            )
        for role in ("DstPairN", "StoreSrcPairN"):
            lines.append(
                f'{role}: {label} is pair_index={pair} & i1={side} '
                f'{{ export {file}{even + 1}_{file}{even}; }}'
            )
lines.append("")

# Double-precision src1 pairs remain on the unit's own register side.
for side, file in ((0, "A"), (1, "B")):
    for pair in range(16):
        even = pair * 2
        lines.append(
            f'Src1Pair: "{file}{even + 1}:{file}{even}" is '
            f'src1_pair_index={pair} & i13=0 & i1={side} '
            f'{{ export {file}{even + 1}_{file}{even}; }}'
        )
lines.append("")

# SUBDP's reverse .L encoding may take src1 from the cross path while src2
# remains local; the S reverse encoding swaps the arithmetic operands instead.
for unit_side in (0, 1):
    local_file = "B" if unit_side else "A"
    for pair in range(16):
        even = pair * 2
        lines.append(
            f'Src2PairLocal: "{local_file}{even + 1}:{local_file}{even}" is '
            f'src2_pair_index={pair} & i18=0 & i1={unit_side} '
            f'{{ export {local_file}{even + 1}_{local_file}{even}; }}'
        )
    for cross in (0, 1):
        file = "B" if unit_side ^ cross else "A"
        for pair in range(16):
            even = pair * 2
            lines.append(
                f'Src1PairX: "{file}{even + 1}:{file}{even}" is '
                f'src1_pair_index={pair} & i13=0 & i1={unit_side} & i12={cross} '
                f'{{ export {file}{even + 1}_{file}{even}; }}'
            )
lines.append("")

# Double-precision source pairs use the src2 field and its cross-path bit.
for unit_side in (0, 1):
    for cross in (0, 1):
        file = "B" if unit_side ^ cross else "A"
        for pair in range(16):
            even = pair * 2
            lines.append(
                f'Src2Pair: "{file}{even + 1}:{file}{even}" is '
                f'src2_pair_index={pair} & i18=0 & i1={unit_side} & i12={cross} '
                f'{{ export {file}{even + 1}_{file}{even}; }}'
            )
lines.append("")

# DPINT/DPTRUNC/DPSP, ABSDP/RCPDP/RSQRDP as cl6x and GAS encode them: src2 the odd register, src1 the low one (SPRUFE8B 3.12).
for side, file in ((0, "A"), (1, "B")):
    for pair in range(16):
        even = pair * 2
        lines.append(
            f'Src2PairDpsp: "{file}{even + 1}:{file}{even}" is '
            f'src2_pair_index={pair} & i18=1 & ra_src1={even} & i1={side} & i12=0 '
            f'{{ export {file}{even + 1}_{file}{even}; }}'
        )
lines.append("")


def offset(name, shift):
    return name if shift == 0 else f"({name} << {shift})"


# SPRUFE8B 2.8.3: only A4-A7/B4-B7 can be circular, so the choice is made at decode time.
lines += [
    "CircM: is base_idx<4 { local m:4 = 0xffffffff; export m; }",
    "CircM: is base_idx>7 { local m:4 = 0xffffffff; export m; }",
    "CircM: is base_idx>=4 & base_idx<=7 & base_idx & i7 { local m:4; c6000_circular_mask(base_idx, i7, m); export m; }",
    "",
]
for suffix, default_shift in (("B", 0), ("H", 1), ("W", 2), ("D", 3), ("N", 0)):
    if suffix == "W":
        lines += [
            "# The address bits an LDW drops: none, or the low two where C6000 Packet Staging set the bit",
            "# that is c_branch_terminal on a branch.",
            "LdwLow: is c_branch_terminal=0 { export 0:4; }",
            "LdwLow: is c_branch_terminal=1 { export 3:4; }",
            "",
        ]
    table = f"MemReg{suffix}"
    scales = ((0, 0), (1, 3)) if suffix == "N" else ((None, default_shift),)
    for sc, shift in scales:
        for mode, sign, off, prefix, update in (
            (0x0, "-", "UCst5", "*-", "none"),
            (0x1, "+", "UCst5", "*+", "none"),
            (0x4, "-", "OffReg", "*-", "none"),
            (0x5, "+", "OffReg", "*+", "none"),
            (0x8, "-", "UCst5", "*--", "pre"),
            (0x9, "+", "UCst5", "*++", "pre"),
            (0xA, "-", "UCst5", "*", "post"),
            (0xB, "+", "UCst5", "*", "post"),
            (0xC, "-", "OffReg", "*--", "pre"),
            (0xD, "+", "OffReg", "*++", "pre"),
            (0xE, "-", "OffReg", "*", "post"),
            (0xF, "+", "OffReg", "*", "post"),
        ):
            left, right = ("(", ")") if sc == 0 else ("[", "]")
            bracket = left if update != "post" else f"{sign}{sign}{left}"
            display = f'"{prefix}" ^ BaseReg ^ "{bracket}" ^ {off} ^ "{right}"'
            field = "ucst5" if off == "UCst5" else "offr"
            pattern = f"mode=0x{mode:x} & {field} & BaseReg & {off} & base_idx & i7 & CircM"
            if sc is not None:
                pattern += f" & scbit={sc}"
            # The constructor commits pre/post updates after the transfer.
            sem = f"local delta:4 = {off};"
            if shift:
                sem += f" delta = delta << {shift};"
            if sign == "-":
                sem += " delta = 0 - delta;"
            sem += " local a:4 = (BaseReg & ~CircM) | ((BaseReg + delta) & CircM); export a;"
            lines.append(f"{table}: {display} is {pattern} {{ {sem} }}")
    lines.append("")

for suffix, shift in (("B", 0), ("H", 1), ("W", 2)):
    table = f"MemLong{suffix}"
    delta = offset("UCst15", shift)
    for y, base in ((0, "B14"), (1, "B15")):
        lines.append(
            f'{table}: "*+{base}[" ^ UCst15 ^ "]" is i7={y} & ucst15 & UCst15 '
            f'{{ local a:4 = {base} + {delta}; export a; }}'
        )
    lines.append("")

OUT.write_text("\n".join(lines))
print(f"wrote {OUT}: {len(lines)} lines")
