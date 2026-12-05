#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""data-page.py with start-up code that loads B14 twice, with different values. Usage: IMAGE [be].

  1000 boot: MVKL 0x1180,B14 ; MVKH 0x1180,B14
  1008       B f ; ADDKPC ret,B3,4
  1010 ret:  MVKL 0x11c0,B14 ; MVKH 0x11c0,B14 ; B B3 ; NOP 5

TI asm6x 8.5.0 output (-mv6740). Two data pages (SPRU187U 7.1.7; the DSBT model, SPRAB89 6.7):
which one f is entered with is not known, so C6000 Data Page gives B14 no value.
"""

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("data_page", Path(__file__).with_name("data-page.py"))
data_page = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data_page)

BOOT = [0x0708C02A, 0x0700006A, 0x00000412, 0x01848162, 0x0708E02A, 0x0700006A, 0x000C0362, 0x00008000]

if __name__ == "__main__":
    data_page.main(BOOT)
