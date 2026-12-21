#!/usr/bin/env python3
"""Compatibility shim: python3 client.py HOST [PORT]  (same as: anyconnect client)."""
import sys

from anyconnect.client import main

if __name__ == "__main__":
    sys.exit(main())
