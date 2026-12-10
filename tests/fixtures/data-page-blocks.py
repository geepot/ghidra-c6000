#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Two images in one program, each with a data page of its own. Usage: IMAGE [be].

Load at 0x1000; C6000DataPageTest.java prepare splits the block at 0x1100 and marks 0x1000 the
entry. TI cl6x 8.3.15 output (-mv6740 --no_compress):

  1000 boot:  MVKL 0x1180,B14 ; MVKH 0x1180,B14      the first image's page
  1008        B f ; ADDKPC r1,B3,4
  1010 r1:    B boot2 ; NOP 5                        into the second image, at its start-up code
  1020 f:     LDW *+B14[3],A4 ; B B3 ; NOP 5         the global at 0x118c
  1100 boot2: MVKL 0x11c0,B14 ; MVKH 0x11c0,B14      the second image's page
  1108        B g ; ADDKPC r3,B3,4
  1110 r3:    B B3 ; NOP 5
  1120 g:     LDW *+B14[3],A4 ; B B3 ; NOP 5         the global at 0x11cc

Each block's functions are entered with the page its own start-up code loads: code comes into
the second block only at boot2, which loads B14 itself.
"""

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("data_page", Path(__file__).with_name("data-page.py"))
data_page = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data_page)

BOOT = [0x0708C02A, 0x0700006A, 0x00000412, 0x01848162, 0x00002012, 0x00008000]
SECOND = {0x1100: 0x0708E02A, 0x1104: 0x0700006A, 0x1108: 0x00000412, 0x110C: 0x01848162, 0x1110: 0x000C0362,
          0x1114: 0x00008000, 0x1120: 0x023862E4, 0x1124: 0x000C0362, 0x1128: 0x00008000, 0x11CC: 0x9ABCDEF0}

if __name__ == "__main__":
    data_page.main(boot=BOOT, h=[], extra=SECOND)
