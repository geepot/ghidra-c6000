#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""auto-init-coff's image, for a run whose list at 1200 is decoded as code before the analysis
(C6000AutoInitCoffTest.java prepare), as an earlier pass may decode the bytes behind a return.
Usage: IMAGE [be]."""

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("auto_init_coff", Path(__file__).with_name("auto-init-coff.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

if __name__ == "__main__":
    module.main()
