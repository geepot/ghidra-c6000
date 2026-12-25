#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""data-page.py's image, with only f (0x1020) as the entry: the start-up code at 0x1000, which loads
DP = 0x1180, is disassembled after analysis has run, as code reached later is (through a pointer in
data, say). C6000DataPageTest.java prepare-late marks 0x1020 the entry; its check "late" first finds
B14 unknown at f, then disassembles 0x1000, lets analysis go on, and wants B14 = 0x1180 at f and h
and f's C without unaff_B14. Usage: IMAGE [be].
"""

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("data_page", Path(__file__).with_name("data-page.py"))
data_page = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data_page)

if __name__ == "__main__":
    data_page.main()
