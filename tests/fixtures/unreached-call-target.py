#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""unreached-call-landing's image, checked for one more thing: f's C must hold no block of the code at
g's entry, the target of the latched call, as unreachable. Usage: IMAGE [be]. See
unreached-call-landing.py for the source; C6000UnreachedCallLandingTest.java runs with "target"."""

from pathlib import Path
import runpy

if __name__ == "__main__":
    runpy.run_path(str(Path(__file__).with_name("unreached-call-landing.py")), run_name="__main__")
