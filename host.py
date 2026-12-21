#!/usr/bin/env python3
"""Compatibility shim: python3 host.py --bind [...]  (same as: anyconnect host)."""
import sys

from anyconnect.host import main

if __name__ == "__main__":
    sys.exit(main())
