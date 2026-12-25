#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""latch-next-nest's image, where the test does not declare s (114c). Usage: IMAGE [be].

w's wait ends right where s begins, and a jump that always goes has left before it. An import finds s only when it finds a call of it,
which can be after w's nest is latched: nothing of w's may land in s then either, or s would flow into w.

C6000LatchNextNestTest.java prepare-late declares the other functions.
"""

from pathlib import Path
import runpy

if __name__ == "__main__":
    runpy.run_path(str(Path(__file__).with_name("latch-next-nest.py")), run_name="__main__")
