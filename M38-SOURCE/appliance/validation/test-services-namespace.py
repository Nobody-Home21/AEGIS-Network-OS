#!/usr/bin/env python3
"""Current-image namespace guard regressions for the retained services entry point.

The 0.6 kernel creates more inert fallback tunnel devices than the historical
lo/sit-only capture. Reuse the current captured inventory and adversarial stub
suite; historical 0.5 sources and their receipts remain preserved separately.
No native networking or appliance operation is performed on the host.
"""
from pathlib import Path
import runpy

if __name__ == "__main__":
    runpy.run_path(str(Path(__file__).with_name("test-core-m06-namespace.py")), run_name="__main__")
