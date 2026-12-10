#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""data-page.py with an h that borrows B14 as a spare register. Usage: IMAGE [be].

  1040 h:    STW B14,*B15--[2] ; MV A4,B14 ; ADD A4,B14,A4
  104c       LDW *++B15[2],B14 ; NOP 4 ; B B3 ; NOP 5

TI cl6x 8.3.15 output (-mv6740 --no_compress). h keeps B14 on the stack, writes it, loads it back
and calls nothing: no function is entered while B14 holds something else and h returns the page
(SPRAB89 3.2), so f and h are still entered with B14 = 0x1180. data-page-borrow-call.py calls f
in between: nothing is given there.
"""

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("data_page", Path(__file__).with_name("data-page.py"))
data_page = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data_page)

H = [0x073C54F6, 0x071018F2, 0x02389AB0, 0x073C52E6, 0x00006000, 0x000C0362, 0x00008000]

if __name__ == "__main__":
    data_page.main(h=H)
