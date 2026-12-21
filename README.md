# anyconnect

Two files: `host.py` and `client.py`.

- **`host.py --bind`** — prints an 8-character ASCII code (one line on stdout),
  binds a TCP server on all interfaces (`0.0.0.0:PORT`, default 9000) and
  serves `{"code": ..., "devices": [...]}` to any client that connects.
- **`client.py HOST [PORT]`** — connects to the host, prompts for the code
  (only the correct code opens the TUI), the TUI lists all device names,
  and typing the right number makes it `ssh` into that device.

Devices are configured in the host (edit `DEFAULT_DEVICES` in `host.py` or
pass `--devices FILE` with a JSON list). Each device supports `name`, `host`,
`port` (default 22), `user`, `key` (ssh `-i` path) and `via` (ssh `-J` jump host).

To make the host reachable across firewalls, install the pinggy SDK
(`pip install pinggy`) and start the host with `--tunnel pinggy`; the host
then prints a `PUBLIC <url>` line with the tunnel URL, which the client can
use as its `HOST` argument.

## Run

```bash
# host (on the "host" device)
python3 host.py --bind --port 9000 --devices devices.json

# client (on any device)
python3 client.py HOST [PORT]
```

`HOST` can be an IP/hostname or a public tunnel URL. The client asks
`Enter code:` — type the 8-character code from the host. On success the
TUI lists the devices; type a number to ssh into it.
