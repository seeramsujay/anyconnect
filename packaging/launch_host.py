"""PyInstaller entry point for the anyconnect-host binary.

The anyconnect modules are Cython extension modules, which PyInstaller
cannot scan for imports, so the stdlib modules they use are imported here.
"""
import argparse, base64, hashlib, hmac, json, logging, os, re, secrets  # noqa: E401,F401
import signal, socket, socketserver, sys, threading, time, typing  # noqa: E401,F401

import anyconnect.protocol  # noqa: F401
from anyconnect.host import main

if __name__ == "__main__":
    sys.exit(main(prog="anyconnect-host"))
