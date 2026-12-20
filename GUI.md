# Zapret 2 GUI (Linux)

A native Linux front-end for the Flowseal zapret 2 assets (`bin/`, `lists/`,
`lua/`, `utils/` and the `general*.bat` strategies), built with Rust + Dioxus
Desktop. It drives `nfqws2` through a systemd unit (`zapret2.service`) and
nftables (`inet zapret`, NFQUEUE 200).

## Requirements

- Linux x86_64 with systemd, `nft`, `pkexec`, `curl`, `ping`, `xdg-open`
- GTK 3, WebKit2GTK 4.1 and AppIndicator libraries
- Rust 1.83 or newer

## Run

```bash
cargo run --release
```

On first launch the app downloads the pinned `nfqws2` v1.0.8 (`linux-x86_64`)
and Flowseal 2.0.0 resources into `/var/cache/zapret2` when they are missing.
The runtime directories are made world-readable so `nfqws2` can read lists,
Lua scripts and payload blobs after dropping privileges. Override the root
with `ZAPRET2_ROOT` or `ZAPRET2_CACHE_DIR` for development.

Privileged operations (`systemctl`, `nft`, temporary `nfqws2` launches for the
auto-tester and DPI checker, `/etc/hosts`, `sysctl`) are executed on demand
through `pkexec`; the GUI itself runs as the desktop user.

## What it does

- **Dashboard** — install/update/remove the `zapret2` systemd unit, view its
  status and pick a strategy parsed from the official `.bat` files.
- **Settings** — Game Filter modes and port ranges, IPSet modes, YouTube WS
  modes, and replacement of `ACTIVE_DISCORD_UDP.bin` / `ACTIVE_GAME_UDP.bin`.
- **Tests & Diag** — updates lists and `/etc/hosts`, checks nftables, TCP
  timestamps (sysctl), system proxy and conflicting services, clears Discord
  caches, and runs the HTTP+ICMP strategy tester and DPI checker.

Settings are stored in `gui_data/settings.json` under the cache root. The Game
Filter and YouTube WS flags are mirrored into `utils/game_filter.enabled` and
`utils/youtube_ws.enabled`.

## Strategy parsing

Each `general*.bat` is parsed from its caret-continued `winws2.exe` command.
Windows-only WinDivert flags (`--wf-*`) are removed, empty options are dropped,
and the Linux queue header (`--uid=0:0 --fwmark=0x40000000 --qnum=200
--chdir`) is prepended. Traffic selection is generated as nftables rules from the
`--wf-tcp-out` / `--wf-udp-out` port lists. Placeholders (`%BIN%`, `%LISTS%`,
`%LUA%`, `%GameFilterTCP%`, `%GameFilterUDP%`, `%GameFilter%`,
`%YoutubeWSOptions%`, `%YoutubeWSProfile%`, `%~dp0`) are expanded with
absolute paths under the cache root.
