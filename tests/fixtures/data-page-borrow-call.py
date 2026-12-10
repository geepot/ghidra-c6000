#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""data-page-borrow.py with a call while B14 is borrowed. Usage: IMAGE [be].

  1040 h:    STW B14,*B15--[2] ; MV A4,B14
  1048       B f ; ADDKPC r,B3,4
  1050 r:    LDW *++B15[2],B14 ; NOP 4 ; B B3 ; NOP 5

TI cl6x 8.3.15 output (-mv6740 --no_compress). Known-bad: f is entered from h with B14 holding
h's argument, not the page, so C6000 Data Page gives B14 no value.
"""

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("data_page", Path(__file__).with_name("data-page.py"))
data_page = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data_page)

H = [0x073C54F6, 0x071018F2, 0x0FFFFC12, 0x01848162, 0x073C52E6, 0x00006000, 0x000C0362, 0x00008000]

if __name__ == "__main__":
    data_page.main(h=H)
