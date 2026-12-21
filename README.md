# anyconnect

Share SSH access to your devices behind a one-time 8-character code.

- **host:** prints a code, then serves your device list *only* to clients
  that prove they know the code.
- **client:** asks for the code, shows the devices, and runs `ssh` into the
  one you pick.

It uses only the Python standard library. It also ships as two
Cython-compiled binaries, `anyconnect-host` and `anyconnect-client`, that
need no Python on the target machine.

## Install

One line installs both binaries to `~/.local/bin`, with no root and the checksums verified:

```bash
curl -fsSL https://raw.githubusercontent.com/seeramsujay/anyconnect/master/install.sh | sh
```

On the machine that shares your devices, add `--autostart` to run the host
at every boot:

```bash
curl -fsSL https://raw.githubusercontent.com/seeramsujay/anyconnect/master/install.sh | sh -s -- --autostart
```

With `--autostart`, the installer:

- creates `~/.config/anyconnect/devices.json`, which lists this machine
  (edit it to add your other devices)
- creates a **persistent code** in `~/.config/anyconnect/code`, so the code
  stays the same across reboots and you can connect when you're away
- installs a systemd user service with lingering on, so it starts at boot
  before anyone logs in and restarts if it crashes. Without systemd, it
  falls back to desktop-login autostart.
- prints the code, the connect command and where the logs are

Other options: `--tunnel` / `--token TOKEN` (pinggy, to reach the host from
outside your LAN), `--port N`, `--host-only`, `--client-only`,
`--version vX.Y.Z` and `--uninstall`. Re-running the installer updates the
binaries and restarts the service.

## Quick start

```bash
# on the machine that can reach your devices
anyconnect-host --bind --devices devices.json    # prints e.g. 7K3QX9MD
# on any other machine
anyconnect-client HOST                           # Enter code: 7k3q x9md
```

Prebuilt binaries are for Linux x86-64 with glibc 2.39 or newer. From
source, the same commands are `python3 host.py --bind ...` and
`python3 client.py HOST [PORT]`, or `python3 -m anyconnect host|client ...`.

## Devices

See `devices.example.json`. Each device has these fields:

| field  | required | meaning                                   |
|--------|----------|-------------------------------------------|
| `name` | yes      | label shown in the menu (unique)          |
| `host` | yes      | hostname or IP                            |
| `port` | no       | SSH port (default 22)                     |
| `user` | no       | SSH user                                  |
| `key`  | no       | identity file on the **client** (`ssh -i`, `~` expanded) |
| `via`  | no       | jump host(s) (`ssh -J`), e.g. `admin@gw:22` |

The host checks the file at startup and points to the bad entry, so typos
fail loudly instead of breaking a connection later. Without `--devices`, the
host uses `DEFAULT_DEVICES` in `anyconnect/host.py`.

## Options

**Host:** `--host ADDR` (default `0.0.0.0`; `::` for IPv4+IPv6), `--port`
(default 9000, or `$ANYCONNECT_PORT`), `--tunnel pinggy`,
`--pinggy-token`, `--code-file FILE` (keep the code across restarts;
created with mode 600; delete it to rotate), `--max-clients` (default 32), `--max-failures` (default
100; after that many wrong codes the host refuses everyone until it is
restarted with a new code), `-v` to log every connection.

**Client:** `HOST` accepts `ip`, `name`, `host:port`, `[v6]:port` or a
`tcp://` URL. `-d NAME|N` skips the menu, `-n` prints the ssh command
without running it, and `--ssh-arg=-A` passes extra ssh arguments. Set
`$ANYCONNECT_CODE` to skip the prompt (useful in scripts). Input is
case-insensitive and ignores spaces and dashes. `O`, `I` and `L` are read as
`0`, `1` and `1`.

## Security

The code **never crosses the network**. Both sides derive a key with
`scrypt(code, random salt)` and use it as follows:

- The client proves it knows the code (HMAC challenge-response with fresh
  nonces on both sides). Without the code, a client gets nothing: no device
  names and no addresses.
- The host proves it knows the code too, so a fake host cannot feed the
  client a device list of its choosing.
- The device list is encrypted and authenticated (encrypt-then-MAC) with
  per-connection keys.
- Each device field is validated on both sides before it reaches `ssh`'s
  argv, and the destination comes after `--`. This blocks
  `-oProxyCommand=...` style injection.
- Wrong codes cost a 1-second delay, concurrent handshakes are capped, and
  the host locks itself after `--max-failures`.

A new code is generated every time the host starts, unless you use
`--code-file` (which `--autostart` does). A persistent code stays valid
longer, so rotate it if you think it has leaked. SSH itself still does
the real authentication (your keys or passwords and host-key checking).
anyconnect only decides who gets to see the device list.

The handshake uses only stdlib primitives (scrypt, HMAC-SHA256), so there
are no dependencies to install. It has not been externally audited.

## Works from anywhere (ssh relay)

The client does not ssh to the device's own address, which is usually a LAN
address you can't reach from outside. It runs `ssh` with a `ProxyCommand`
that connects to the **host**, proves the code, and asks the host to open the
connection to the device you picked. The host dials the device from its own
network, so the one tunnel to the host is all you need. This also reaches
other devices on the host's network.

- sshd is never exposed to the internet: nobody without the code can open a
  relay. ssh's own login (keys or password) still applies on top.
- The relay only goes to devices in the host's device list, never to an
  address the client picks.
- The code goes to the ProxyCommand through the environment, not the command
  line, so it does not show up in `ps`.
- `--direct` skips the relay (ssh straight to the device address), and devices
  with a `via` jump host are always direct.
- Both sides need 2.2.0 or newer.

## ntfy notifications and tmux

`--ntfy TOPIC` makes the host publish to an [ntfy](https://ntfy.sh) topic:
the address to connect to on every start (the new tunnel URL included), and a
notice for each client that connects or sends a wrong code (wrong-code notices
are limited to one a minute). **The code is never sent.** The installer's
`--autostart` creates one random topic, keeps it in
`~/.config/anyconnect/ntfy-topic`, and reuses it on every bind. Use `--no-ntfy`
to turn it off. Anyone who knows the topic can read the address, so keep it
private; they still can't connect without the code.

Subscribe to the topic in the ntfy phone app for instant alerts. On the client,
`anyconnect-client --ntfy TOPIC` looks up the latest address, so you don't copy
changing tunnel URLs (ntfy.sh keeps messages for 12 hours).

`anyconnect-client --tmux` (or `ANYCONNECT_TMUX=1`) attaches to a tmux session
named `anyconnect` on the device, creating it if needed, so your work survives
dropped connections. Without tmux on the device it falls back to a plain shell.

## Reach across firewalls

The protocol is raw TCP, so the tunnel has to forward TCP. Pinggy does this;
cloudflared quick tunnels only forward HTTP(S). Run the host with
`--tunnel pinggy` (needs `pip install pinggy`, already included in the
host binary). The host then prints a `PUBLIC tcp://...` line, which you pass to
the client as `HOST`. Free pinggy tunnels expire after 60 minutes; use
`--pinggy-token` / `$PINGGY_TOKEN` for persistent ones.

## Build the binaries

```bash
./build.sh   # -> dist/anyconnect-host, dist/anyconnect-client  (NO_PINGGY=1 to leave out the tunnel SDK)
```

`build.sh` creates `.build-venv`, compiles the modules to C extensions
with Cython, and packs them with a Python runtime into two executables
with PyInstaller. Only the host includes pinggy, and no `.py` source for
the compiled modules ends up in either binary. The binaries are tied to
the build machine's OS, architecture and glibc version, so build on the
oldest Linux you want to run on.

To build a compiled wheel (which installs `anyconnect`, `anyconnect-host`
and `anyconnect-client` commands), run `pip wheel .`, or
`ANYCONNECT_PURE=1 pip wheel .` for a pure-Python one.

## Tests

```bash
make test     # python3 -m unittest discover -s tests
```

The tests cover the handshake, wrong codes, lockout, impostor hosts,
garbage input, 16 concurrent clients, ssh-argument injection, target
parsing, and a full host/client run through real processes.
