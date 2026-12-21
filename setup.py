"""Compiles the anyconnect modules with Cython.

Set ANYCONNECT_PURE=1 to build a pure-Python package instead.
"""
import os

from setuptools import setup
from setuptools.command.build_py import build_py

COMPILED = ["protocol", "host", "client", "cli", "notify"]
PURE = os.environ.get("ANYCONNECT_PURE") == "1"


class build_py_no_source(build_py):
    """Do not ship .py source for modules that are compiled."""

    def find_package_modules(self, package, package_dir):
        mods = super().find_package_modules(package, package_dir)
        if PURE:
            return mods
        return [m for m in mods if not (m[0] == "anyconnect" and m[1] in COMPILED)]

    def find_data_files(self, package, src_dir):
        files = super().find_data_files(package, src_dir)
        if PURE:
            return files
        drop = {"{}.py".format(m) for m in COMPILED}
        return [f for f in files if os.path.basename(f) not in drop
                and not f.endswith((".c", ".so", ".pyd"))]


ext_modules = []
if not PURE:
    from Cython.Build import cythonize

    ext_modules = cythonize(
        ["anyconnect/{}.py".format(m) for m in COMPILED],
        build_dir="build/cython",
        compiler_directives={"language_level": "3", "binding": True,
                             "embedsignature": True},
        quiet=True,
    )

setup(ext_modules=ext_modules, cmdclass={"build_py": build_py_no_source})
