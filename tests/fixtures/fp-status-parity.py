#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every floating-point instruction family that sets status bits, one per fetch packet. IMAGE CASES.tsv [be].

Load at 0x1000 without auto-analysis. The words are TI asm6x 8.5.0 output (-mv6740) for the
listing below; the rest of each 32-byte packet is NOP. In the four unary forms with a pair source
(ABSDP, DPSP, DPINT, DPTRUNC) src1 is set to the pair's low register, as cl6x 8.3.15 and GNU as
encode them (dp-convert-src1.py); asm6x 8.5.0 leaves it 0. Sources are A2/B2 or A3:A2/B3:B2 (src1)
and A12/B12 or A13:A12/B13:B12 (src2), so one set of register values serves every row.
C6000FpStatusParityTest.java steps each instruction over special operands and all four rounding
modes in this language and in its exact counterpart (analysis against default, c67x-analysis
against c67x), and requires the same FADCR, FAUCR and FMCR (SPRUFE8B 2.10.1-2.10.3).
"""
from pathlib import Path
import struct
import sys

# (mnemonic, word): asm6x -mv6740
CASES = [
    ('ABSDP', 0x02358B20),    # ABSDP .S1 A13:A12,A5:A4
    ('ABSSP', 0x02300F22),    # ABSSP .S2 B12,B4
    ('ADDSP', 0x02304218),    # ADDSP .L1 A2,A12,A4
    ('SUBSP', 0x0230423A),    # SUBSP .L2 B2,B12,B4
    ('ADDDP', 0x02304318),    # ADDDP .L1 A3:A2,A13:A12,A5:A4
    ('SUBDP', 0x0230433A),    # SUBDP .L2 B3:B2,B13:B12,B5:B4
    ('MPYSP', 0x02304E00),    # MPYSP .M1 A2,A12,A4
    ('MPYDP', 0x02304702),    # MPYDP .M2 B3:B2,B13:B12,B5:B4
    ('MPYSPDP', 0x023045B0),  # MPYSPDP .M1 A2,A13:A12,A5:A4
    ('MPYSP2DP', 0x023045F2), # MPYSP2DP .M2 B2,B12,B5:B4
    ('SPDP', 0x023000A0),     # SPDP .S1 A12,A5:A4
    ('DPSP', 0x0235813A),     # DPSP .L2 B13:B12,B4
    ('INTSP', 0x02300958),    # INTSP .L1 A12,A4
    ('INTSPU', 0x0230093A),   # INTSPU .L2 B12,B4
    ('SPINT', 0x02300158),    # SPINT .L1 A12,A4
    ('SPTRUNC', 0x0230017A),  # SPTRUNC .L2 B12,B4
    ('DPINT', 0x02358118),    # DPINT .L1 A13:A12,A4
    ('DPTRUNC', 0x0235803A),  # DPTRUNC .L2 B13:B12,B4
    ('CMPEQSP', 0x02304E20),  # CMPEQSP .S1 A2,A12,A4
    ('CMPGTSP', 0x02304E62),  # CMPGTSP .S2 B2,B12,B4
    ('CMPLTSP', 0x02304EA0),  # CMPLTSP .S1 A2,A12,A4
    ('CMPEQDP', 0x02304A22),  # CMPEQDP .S2 B3:B2,B13:B12,B4
    ('CMPGTDP', 0x02304A60),  # CMPGTDP .S1 A3:A2,A13:A12,A4
    ('CMPLTDP', 0x02304AA2),  # CMPLTDP .S2 B3:B2,B13:B12,B4
]


def main():
    if len(sys.argv) not in (3, 4) or len(sys.argv) == 4 and sys.argv[3] != 'be':
        raise SystemExit(__doc__)
    endian = '>' if len(sys.argv) == 4 else '<'
    image = bytearray(32 * len(CASES))
    for index, (_, word) in enumerate(CASES):
        struct.pack_into(endian + 'I', image, 32 * index, word)
    Path(sys.argv[1]).write_bytes(image)
    Path(sys.argv[2]).write_text(''.join(f'{index}\t{name}\n' for index, (name, _) in enumerate(CASES)))


if __name__ == '__main__':
    main()
