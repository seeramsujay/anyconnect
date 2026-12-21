#!/usr/bin/env bash
# Build dist/anyconnect: a single-file executable whose code is compiled
# with Cython (C extension modules), bundled with PyInstaller together with
# a Python runtime. The target machine needs no Python install.
#
#   ./build.sh                 # build (includes pinggy tunnel support)
#   NO_PINGGY=1 ./build.sh     # build without pinggy
#   PYTHON=python3.13 ./build.sh
set -euo pipefail
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"
VENV=.build-venv
STAGE=build/stage

if [ ! -x "$VENV/bin/python" ]; then
  if command -v uv >/dev/null; then
    uv venv -q --python "$PYTHON" "$VENV"
  else
    "$PYTHON" -m venv "$VENV"
  fi
fi
PY="$VENV/bin/python"
if command -v uv >/dev/null; then PIP=(uv pip install -q --python "$PY"); else PIP=("$PY" -m pip install -q); fi

"${PIP[@]}" -U "cython>=3.0" "setuptools>=69" "pyinstaller>=6.0"
HIDDEN=()
if [ -z "${NO_PINGGY:-}" ]; then
  if "${PIP[@]}" -U pinggy; then
    HIDDEN+=(--collect-all pinggy)
  else
    echo "warning: pinggy install failed; building without tunnel support" >&2
  fi
fi

echo ">> cythonizing"
rm -rf build/cython "$STAGE"
"$PY" setup.py -q build_ext --build-lib "$STAGE" --build-temp build/temp
cp anyconnect/__init__.py anyconnect/__main__.py "$STAGE/anyconnect/"
# The stage must hold only compiled modules, so no .py source gets bundled.
for m in protocol host client cli; do
  ls "$STAGE"/anyconnect/$m.*.so >/dev/null
  test ! -e "$STAGE/anyconnect/$m.py"
done

echo ">> bundling"
"$PY" -m PyInstaller --noconfirm --clean --onefile --name anyconnect \
  --paths "$STAGE" \
  --hidden-import anyconnect.protocol --hidden-import anyconnect.host \
  --hidden-import anyconnect.client --hidden-import anyconnect.cli \
  "${HIDDEN[@]}" \
  --distpath dist --workpath build/pyinstaller --specpath build \
  --log-level WARN packaging/launcher.py

echo ">> smoke test"
./dist/anyconnect --version
ls -lh dist/anyconnect
