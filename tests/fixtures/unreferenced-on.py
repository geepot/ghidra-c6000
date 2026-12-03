#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The unreferenced.py image, analysed with C6000 Unreferenced Functions enabled. Usage: IMAGE [be]."""

from pathlib import Path
import runpy

runpy.run_path(str(Path(__file__).with_name("unreferenced.py")), run_name="__main__")
