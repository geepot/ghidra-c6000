#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The device-map-dm6446 image, with the option left at Auto. Usage: IMAGE [be].

Load at 0x1000 with auto-analysis; C6000DeviceMapTest.java prepare-dm6446-auto makes each function an
entry. The code addresses the DM6446's system module, PLL controller 1 and PSC, and other blocks of its:
no evidence of a C674x device, so only the megamodule's block is made.
"""

from pathlib import Path
import runpy

runpy.run_path(str(Path(__file__).with_name("device-map-dm6446.py")), run_name="__main__")
