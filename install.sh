#!/bin/sh
# anyconnect installer: installs anyconnect-host and anyconnect-client.
# No root needed. Re-running updates in place and restarts the host service.
set -eu

REPO="seeramsujay/anyconnect"

usage() {
  cat <<'USAGE'
Install anyconnect-host and anyconnect-client (Linux x86-64).

  curl -fsSL https://raw.githubusercontent.com/seeramsujay/anyconnect/master/install.sh | sh
  curl -fsSL https://raw.githubusercontent.com/seeramsujay/anyconnect/master/install.sh | sh -s -- --autostart

Options:
  --autostart        run the host at every boot (systemd user service), or,
                     without systemd, whenever the desktop session starts
  --tunnel           the host also opens a pinggy TCP tunnel (reach it outside your LAN)
  --token TOKEN      pinggy token for a stable tunnel URL (implies --tunnel; stored mode 600)
  --ntfy TOPIC       ntfy topic to announce on (default: a random one, created once and kept)
  --no-ntfy          do not use ntfy
  --port N           host port (default 9000)
  --host-only        install only anyconnect-host
  --client-only      install only anyconnect-client
  --version vX.Y.Z   install a specific release (default: latest)
  --bin-dir DIR      where to put the binaries (default ~/.local/bin)
  --uninstall        remove the binaries and autostart (keeps your config)
USAGE
}

VERSION="latest"
BIN_DIR="$HOME/.local/bin"
CONF_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/anyconnect"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/anyconnect"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
UNIT="anyconnect-host.service"
XDG_ENTRY="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/anyconnect-host.desktop"
WANT_HOST=1
WANT_CLIENT=1
AUTOSTART=0
TUNNEL=0
TOKEN=""
NTFY=""
NO_NTFY=0
PORT=9000
UNINSTALL=0

say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --autostart) AUTOSTART=1 ;;
    --tunnel) TUNNEL=1 ;;
    --token) [ $# -ge 2 ] || die "--token needs a value"; TOKEN=$2; TUNNEL=1; shift ;;
    --ntfy) [ $# -ge 2 ] || die "--ntfy needs a value"; NTFY=$2; shift ;;
    --no-ntfy) NO_NTFY=1 ;;
    --port) [ $# -ge 2 ] || die "--port needs a value"; PORT=$2; shift ;;
    --host-only) WANT_CLIENT=0 ;;
    --client-only) WANT_HOST=0 ;;
    --version) [ $# -ge 2 ] || die "--version needs a value"; VERSION=$2; shift ;;
    --bin-dir) [ $# -ge 2 ] || die "--bin-dir needs a value"; BIN_DIR=$2; shift ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

case "$PORT" in ''|*[!0-9]*) die "--port must be a number" ;; esac
{ [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ]; } || die "--port must be 1-65535"
{ [ "$WANT_HOST" = 1 ] || [ "$WANT_CLIENT" = 1 ]; } || die "--host-only and --client-only together install nothing"
if [ "$AUTOSTART" = 1 ] && [ "$WANT_HOST" = 0 ]; then die "--autostart needs the host"; fi
case "$BIN_DIR" in /*) ;; *) BIN_DIR="$(pwd)/$BIN_DIR" ;; esac

START="$CONF_DIR/start-host.sh"

has_systemd_user() {
  command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1
}

stop_xdg_host() {
  pkill -f "$START" 2>/dev/null || true
  pkill -f "$BIN_DIR/anyconnect-host --bind" 2>/dev/null || true
}

remove_autostart() {
  if [ -f "$UNIT_DIR/$UNIT" ]; then
    if has_systemd_user; then
      systemctl --user disable --now "$UNIT" >/dev/null 2>&1 || true
    fi
    rm -f "$UNIT_DIR/$UNIT"
    if has_systemd_user; then systemctl --user daemon-reload || true; fi
  fi
  if [ -f "$XDG_ENTRY" ]; then
    rm -f "$XDG_ENTRY"
    stop_xdg_host
  fi
  rm -f "$START"
}

# ------------------------------------------------------------------ uninstall
if [ "$UNINSTALL" = 1 ]; then
  remove_autostart
  rm -f "$BIN_DIR/anyconnect-host" "$BIN_DIR/anyconnect-client"
  say "anyconnect removed. Your config is still in $CONF_DIR (delete it if you like)."
  exit 0
fi

# ------------------------------------------------------------------ checks
[ "$(uname -s)" = "Linux" ] || die "prebuilt binaries are Linux-only; on $(uname -s) run from source: https://github.com/$REPO"
case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  *) die "no prebuilt binary for $(uname -m); build from source with ./build.sh" ;;
esac
if command -v ldd >/dev/null 2>&1; then
  GLIBC=$(ldd --version 2>&1 | head -n1 | grep -oE '[0-9]+\.[0-9]+$' || true)
  if [ -n "$GLIBC" ] && [ "$(printf '2.39\n%s\n' "$GLIBC" | sort -V | head -n1)" != "2.39" ]; then
    die "glibc $GLIBC is too old (the binaries need 2.39+, e.g. Ubuntu 24.04); build from source with ./build.sh"
  fi
fi

# fetch URL FILE: silent. fetch_progress URL FILE: shows a progress bar when
# stderr is a terminal (it still is under "curl ... | sh").
if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
  fetch_progress() {
    if [ -t 2 ]; then curl -fL --retry 3 -# -o "$2" "$1"; else fetch "$1" "$2"; fi
  }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
  fetch_progress() {
    if [ -t 2 ]; then wget -q --show-progress -O "$2" "$1"; else fetch "$1" "$2"; fi
  }
else
  die "need curl or wget"
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  die "need sha256sum or shasum"
fi

if [ -n "${ANYCONNECT_BASE_URL:-}" ]; then
  BASE=$ANYCONNECT_BASE_URL  # mirrors / testing
elif [ "$VERSION" = latest ]; then
  BASE="https://github.com/$REPO/releases/latest/download"
else
  BASE="https://github.com/$REPO/releases/download/$VERSION"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

# ------------------------------------------------------------------ download
say "Downloading anyconnect ($VERSION)"
fetch "$BASE/SHA256SUMS" "$TMP/SHA256SUMS" || die "cannot download $BASE/SHA256SUMS"

install_bin() {  # install_bin host|client
  asset="anyconnect-$1-linux-$ARCH"
  say "Downloading $asset"
  fetch_progress "$BASE/$asset" "$TMP/$asset" || die "cannot download $asset"
  want=$(grep " $asset\$" "$TMP/SHA256SUMS" | cut -d' ' -f1 || true)
  [ -n "$want" ] || die "$asset is missing from SHA256SUMS"
  got=$(sha "$TMP/$asset")
  [ "$want" = "$got" ] || die "checksum mismatch for $asset (expected $want, got $got)"
  chmod 755 "$TMP/$asset"
  mkdir -p "$BIN_DIR"
  # mv swaps the file atomically, so a running host is not disturbed.
  mv -f "$TMP/$asset" "$BIN_DIR/anyconnect-$1"
  say "Installed $BIN_DIR/anyconnect-$1 ($("$BIN_DIR/anyconnect-$1" --version))"
}
if [ "$WANT_HOST" = 1 ]; then install_bin host; fi
if [ "$WANT_CLIENT" = 1 ]; then install_bin client; fi

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) warn "$BIN_DIR is not in your PATH. Add this line to ~/.profile:
    export PATH=\"$BIN_DIR:\$PATH\"" ;;
esac

if [ "$AUTOSTART" = 0 ]; then
  # Plain install or update: restart an existing autostarted host, if any.
  if [ "$WANT_HOST" = 1 ] && [ -f "$UNIT_DIR/$UNIT" ] && has_systemd_user; then
    systemctl --user restart "$UNIT"
    say "Restarted $UNIT on the new version"
  elif [ "$WANT_HOST" = 1 ] && [ -f "$XDG_ENTRY" ] && [ -x "$START" ]; then
    stop_xdg_host
    nohup "$START" >/dev/null 2>&1 &
    say "Restarted anyconnect-host on the new version"
  elif [ "$WANT_HOST" = 1 ]; then
    say "Done. Start the host with:  anyconnect-host --bind --devices devices.json"
    echo "    (re-run the installer with --autostart to start it at every boot)"
  else
    say "Done. Connect with:  anyconnect-client HOST"
  fi
  exit 0
fi

# ------------------------------------------------------------------ autostart
mkdir -p "$CONF_DIR" "$STATE_DIR"
chmod 700 "$CONF_DIR"
DEVICES="$CONF_DIR/devices.json"
CODE_FILE="$CONF_DIR/code"
ENV_FILE="$CONF_DIR/env"

LAN_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1 || true)

if [ ! -f "$DEVICES" ]; then
  NAME=$(hostname 2>/dev/null || echo this-machine)
  cat > "$DEVICES" <<JSON
{
  "devices": [
    {"name": "$NAME", "host": "${LAN_IP:-$NAME}", "user": "$(id -un)"}
  ]
}
JSON
  say "Created $DEVICES (lists this machine; add your other devices there)"
fi
"$BIN_DIR/anyconnect-host" --help >/dev/null  # binary works

if [ -n "$TOKEN" ]; then
  ( umask 077; printf 'PINGGY_TOKEN=%s\n' "$TOKEN" > "$ENV_FILE" )
fi

ARGS="--bind --port $PORT --devices $DEVICES --code-file $CODE_FILE"
# One fixed ntfy topic, created once: every (re)start announces the current
# address on it, and the code is never sent. Anyone who knows the topic can
# read the address and the connect/wrong-code notices, so it is random.
NTFY_FILE="$CONF_DIR/ntfy-topic"
if [ "$NO_NTFY" = 0 ]; then
  if [ -n "$NTFY" ]; then
    ( umask 077; printf '%s\n' "$NTFY" > "$NTFY_FILE" )
  elif [ ! -s "$NTFY_FILE" ]; then
    ( umask 077; printf 'anyconnect-%s\n' "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-24)" > "$NTFY_FILE" )
  fi
  NTFY=$(head -n1 "$NTFY_FILE")
  ARGS="$ARGS --ntfy $NTFY"
fi
if [ "$TUNNEL" = 1 ]; then ARGS="$ARGS --tunnel pinggy"; fi
remove_autostart

if has_systemd_user; then
  mkdir -p "$UNIT_DIR"
  cat > "$UNIT_DIR/$UNIT" <<UNITFILE
[Unit]
Description=anyconnect host (share SSH access to your devices)
Documentation=https://github.com/$REPO
StartLimitIntervalSec=0

[Service]
EnvironmentFile=-$ENV_FILE
ExecStart=$BIN_DIR/anyconnect-host $ARGS
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
UNITFILE
  systemctl --user daemon-reload
  systemctl --user enable --now "$UNIT" >/dev/null 2>&1 \
    || die "could not start $UNIT; see: journalctl --user -u $UNIT"
  # Lingering starts user services at boot, before anyone logs in.
  ME=$(id -un)
  if [ "$(loginctl show-user "$ME" -p Linger --value 2>/dev/null || true)" != yes ]; then
    loginctl enable-linger "$ME" >/dev/null 2>&1 || true
  fi
  if [ "$(loginctl show-user "$ME" -p Linger --value 2>/dev/null || true)" = yes ]; then
    WHEN="at every boot, even before you log in"
  else
    WHEN="when you log in (for boot, run: sudo loginctl enable-linger $ME)"
  fi
  LOGS="journalctl --user -u $UNIT -f"
  RESTART="systemctl --user restart $UNIT"
else
  LOG="$STATE_DIR/host.log"
  cat > "$START" <<SCRIPT
#!/bin/sh
# Started at login by $XDG_ENTRY (anyconnect installer)
[ -f "$ENV_FILE" ] && . "$ENV_FILE" && export PINGGY_TOKEN
until "$BIN_DIR/anyconnect-host" $ARGS >>"$LOG" 2>&1; do sleep 10; done
SCRIPT
  chmod 700 "$START"
  mkdir -p "$(dirname "$XDG_ENTRY")"
  cat > "$XDG_ENTRY" <<DESKTOP
[Desktop Entry]
Type=Application
Name=anyconnect host
Exec=$START
X-GNOME-Autostart-enabled=true
NoDisplay=true
DESKTOP
  nohup "$START" >/dev/null 2>&1 &
  WHEN="whenever your desktop session starts"
  LOGS="tail -f $LOG"
  RESTART="pkill -f anyconnect-host; nohup $START &"
fi

i=0
while [ ! -s "$CODE_FILE" ] && [ "$i" -lt 30 ]; do sleep 0.5; i=$((i + 1)); done
[ -s "$CODE_FILE" ] || die "the host did not start; check: $LOGS"

echo
say "anyconnect-host is running and will start $WHEN."
echo "    code:     $(cat "$CODE_FILE")   (kept across reboots; to change it: rm $CODE_FILE && $RESTART)"
echo "    connect:  anyconnect-client ${LAN_IP:-<this-machine-ip>} $PORT"
if [ "$TUNNEL" = 1 ]; then
  echo "    tunnel:   the PUBLIC tcp://... address is in the logs"
  if [ -z "$TOKEN" ]; then
    echo "              free pinggy URLs change on every restart and expire after 60 min; use --token for a stable one"
  fi
fi
if [ "$NO_NTFY" = 0 ]; then
  echo "    ntfy:     topic $NTFY"
  echo "              phone: install the ntfy app, subscribe to that topic: new addresses and connections arrive instantly"
  echo "              client: anyconnect-client --ntfy $NTFY   (finds the host's latest address by itself)"
fi
if ! command -v tmux >/dev/null 2>&1; then
  echo "    tmux:     not installed here; install it (sudo apt install tmux) so sessions survive disconnects"
fi
echo "    tip:      anyconnect-client --tmux ...  keeps your shell alive across dropped connections"
echo "    devices:  $DEVICES   (after editing: $RESTART)"
echo "    logs:     $LOGS"
if command -v ufw >/dev/null 2>&1; then
  echo "    firewall: if ufw is enabled, allow LAN clients with: sudo ufw allow $PORT/tcp"
fi
