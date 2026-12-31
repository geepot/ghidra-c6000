#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The DM6446's map, chosen by the option. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000DeviceMapTest.java prepare-dm6446 makes each function an entry
and sets "Device memory map" to DM6446. One function every 20h bytes, which returns the word (the
halfword, where the address is not a multiple of four) at the address REGISTERS gives:

  1000 MVK.S1  low half,A3
  1004 MVKH.S1 high half,A3
  1008 LDW.D1T1 *A3,A4, or LDHU.D1T1
  100c NOP 4
  1010 B.S2 B3
  1014 NOP 5

The addresses are the DM6446's: SPRS283H Tables 2-3 and 2-4, and the DM644x peripheral guides. In Auto
(device-map-dm6446-auto) they must give no device's map: the C6748 has MMC/SD0 and SPI0 where the DM6446
has its system module, PLL controllers and PSC. MVK, MVKH, LDW, LDHU, B and NOP from SPRUFE8B. No compiler
output.
"""

from pathlib import Path
import struct
import sys

REGISTERS = [
    0x01800104,  # INTMUX1, the megamodule
    0x01810000,  # PDCCMD, the megamodule
    0x01C40010,  # SYSTEM_INTGEN
    0x01C040AC,  # EDMA3_CC0_PARAM5_DST
    0x01C0226C,  # EDMA3_CC0_SHADOW1_IPRH
    0x01C40910,  # PLLC1_PLLM
    0x01C4189C,  # PSC_MDSTAT39
    0x01E02024,  # ASP_PCR
    0x01C67010,  # GPIO_DIR01
    0x01CDFF04,  # VICP_CFG_SEQ_CTRL
    0x01CDFE02,  # VICP_CFG_VLCD_MODE, a halfword
    0x01E00014,  # EMIFA_CTRL_A2CR: chip select 3 is in use
    0x42000010,  # in chip select 2, at its shadow address
]


def words(register):
    load = 0 if register & 2 else 6                                # LDHU or LDW
    return [
        0x28 | ((register & 0xFFFF) << 7) | (3 << 23),             # MVK.S1
        0x68 | ((register >> 16) << 7) | (3 << 23),                # MVKH.S1
        0x4 | (load << 4) | (1 << 9) | (3 << 18) | (4 << 23),      # LD.D1T1 *+A3[0],A4
        3 << 13,                                                   # NOP 4
        0x362 | (3 << 18),                                         # B.S2 B3
        4 << 13,                                                   # NOP 5
        0, 0,
    ]


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    Path(sys.argv[1]).write_bytes(b"".join(struct.pack(endian + "8I", *words(r)) for r in REGISTERS))


if __name__ == "__main__":
    main()
