#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""data-page.py with 0x11c0 in the word h loads B14 from. Usage: IMAGE [be].

h then enters a second data page (SPRU187U 7.1.7), so C6000 Data Page gives B14 no value.
"""

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("data_page", Path(__file__).with_name("data-page.py"))
data_page = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data_page)

if __name__ == "__main__":
    data_page.main(copy=0x11c0)
