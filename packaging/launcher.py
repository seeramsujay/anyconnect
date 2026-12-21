"""PyInstaller entry point for the single-file binary.

The anyconnect modules are Cython-compiled extension modules, which
PyInstaller cannot scan for imports. The stdlib modules they use are
imported here so they are bundled.
"""
import argparse, base64, hashlib, hmac, json, logging, os, re, secrets  # noqa: E401,F401
import shlex, shutil, signal, socket, socketserver, subprocess, sys  # noqa: E401,F401
import threading, time, typing, urllib.parse  # noqa: E401,F401

import anyconnect.client  # noqa: F401
import anyconnect.host  # noqa: F401
from anyconnect.cli import main

if __name__ == "__main__":
    sys.exit(main())
