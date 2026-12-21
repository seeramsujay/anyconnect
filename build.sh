#!/usr/bin/env bash
# Build dist/anyconnect-host and dist/anyconnect-client: single-file
# executables whose code is compiled with Cython (C extension modules) and
# bundled with PyInstaller together with a Python runtime. The target
# machine needs no Python install. Only the host includes pinggy.
#
#   ./build.sh                 # build (host includes pinggy tunnel support)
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
for m in protocol host client cli notify; do
  ls "$STAGE"/anyconnect/$m.*.so >/dev/null
  test ! -e "$STAGE/anyconnect/$m.py"
done

bundle() {  # bundle NAME LAUNCHER [extra pyinstaller args...]
  local name=$1 launcher=$2; shift 2
  echo ">> bundling $name"
  "$PY" -m PyInstaller --noconfirm --clean --onefile --name "$name" \
    --paths "$STAGE" --hidden-import anyconnect.protocol --hidden-import anyconnect.notify \
    --hidden-import queue --hidden-import urllib.request --hidden-import http.client --hidden-import ssl \
    --exclude-module anyconnect.cli "$@" \
    --distpath dist --workpath "build/pyinstaller-$name" --specpath build \
    --log-level WARN "$launcher"
}

rm -f dist/anyconnect dist/anyconnect-host dist/anyconnect-client
bundle anyconnect-host packaging/launch_host.py \
  --hidden-import anyconnect.host --exclude-module anyconnect.client "${HIDDEN[@]}"
bundle anyconnect-client packaging/launch_client.py \
  --hidden-import anyconnect.client --exclude-module anyconnect.host --exclude-module pinggy

echo ">> smoke test"
./dist/anyconnect-host --version
./dist/anyconnect-client --version
ls -lh dist/anyconnect-host dist/anyconnect-client
