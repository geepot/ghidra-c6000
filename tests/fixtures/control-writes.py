#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Functions whose only effect is a control-register write: the interrupt enable bits (DINT, RINT,
MVC to CSR), the enable mask (MVC to IER) and a flag clear (MVC to ICR, which clears IFR bits).
Nothing in the function reads the register again, so the write is live only past the return.
Usage: IMAGE [be].

Hand-written assembly (cl6x 8.5.0 -mv6740 --abi=eabi --no_compress, linked with the command file
below), no firmware bytes. C6000ControlWritesTest.java prepare declares the six functions.

  off     1000  DINT                      CSR.GIE cleared
  on      1020  RINT                      CSR.GIE restored from TSR
  key     1040  MVC CSR,B0 ; MV B0,A4 ; DINT   returns the old CSR, clears GIE
  restore 1060  MVC B4,CSR                CSR from the argument
  mask    1080  MVC B4,IER                IER from the argument
  ack     10a0  MVC B4,ICR                IFR bits cleared

Each function's C should write its register (IFR for ack), and key should return a value.

    -heap 0
    -stack 0
    MEMORY { CODE: o=0x1000 l=0x400 }
    SECTIONS { .text > CODE }

Source:

            .global off, on, key, restore, mask, ack
            .sect ".text"
    off:    DINT
            BNOP    .S2     B3,5
            .align  32
    on:     RINT
            BNOP    .S2     B3,5
            .align  32
    key:    MVC     .S2     CSR,B0
            MV      .L1X    B0,A4
            DINT
            BNOP    .S2     B3,5
            .align  32
    restore: MVC    .S2     B4,CSR
            BNOP    .S2     B3,5
            .align  32
    mask:   MVC     .S2     B4,IER
            BNOP    .S2     B3,5
            .align  32
    ack:    MVC     .S2     B4,ICR
            BNOP    .S2     B3,5
            .align  32"""

from pathlib import Path
import struct
import sys

PAD = [0x00000000] * 6
WORDS = (
    [0x10004000, 0x008CA362] + PAD
    + [0x10006000, 0x008CA362] + PAD
    + [0x000403E2, 0x02001FD8, 0x10004000, 0x008CA362] + PAD[:4]
    + [0x009003A2, 0x008CA362] + PAD
    + [0x021003A2, 0x008CA362] + PAD
    + [0x019003A2, 0x008CA362] + PAD
)


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "be"):
        raise SystemExit(__doc__)
    endian = ">" if len(sys.argv) == 3 else "<"
    image = bytearray(4 * len(WORDS))
    for index, word in enumerate(WORDS):
        struct.pack_into(endian + "I", image, 4 * index, word)
    Path(sys.argv[1]).write_bytes(image)


if __name__ == "__main__":
    main()
