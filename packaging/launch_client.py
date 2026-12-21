"""PyInstaller entry point for the anyconnect-client binary.

The anyconnect modules are Cython extension modules, which PyInstaller
cannot scan for imports, so the stdlib modules they use are imported here.
"""
import argparse, base64, hashlib, hmac, json, os, re, secrets, shlex  # noqa: E401,F401
import shutil, socket, subprocess, sys, time, typing, urllib.parse  # noqa: E401,F401

import anyconnect.protocol  # noqa: F401
from anyconnect.client import main

if __name__ == "__main__":
    sys.exit(main(prog="anyconnect-client"))
