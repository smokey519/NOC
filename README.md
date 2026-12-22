# NetControl — Home Network SOC Dashboard

A self-hosted, real-time **home network Security Operations Center (SOC)** dashboard. It discovers devices on your LAN, captures live packets with `tshark`, aggregates per-device traffic, flags suspicious patterns, scans ports/CVEs, and renders everything in a black glassmorphism UI over WebSockets.

> Authorized use on networks you own only. No secrets are stored in source control.

---

## Features

- **Device discovery** — `arp-scan` (fallback `nmap -sn`), gateway detection, online/offline tracking, new/disconnected device alerts.
- **Live packet feed** — Wireshark-like stream via `tshark`, throttled, filterable (all/common/system/suspect), ARP toggle.
- **Per-device traffic** — 1s buckets, Mb/s in/out, rolling history, high-traffic alerts.
- **Suspicious-traffic heuristics** — cleartext protocols, risky ports, high packet rate, port-scan patterns, many destinations; cooldowns to avoid spam.
- **Alerts center** — critical/warn/info with badges; tabbed Alerts vs Suspect views.
- **Port scanning & CVE flagging** — `nmap` `-sS -sV -O`, vulners CVE extraction, risk scoring (high/medium/low).
- **Device fingerprinting** — OUI vendor, hostname (reverse DNS), OS hints, guessed type.
- **Recon tools per device** — traceroute, ping, port scan, nickname editing.
- **Persistent state** — nicknames, settings, devices saved to `data/state.json`.
- **Appearance controls** — color pickers for base/secondary/title/packet-feed/source/destination/protocol/info/alert/device/accent text; applied live and persisted.
- **Resilience** — capture auto-restarts on unexpected exit; WebSocket reconnect uses exponential backoff; `/api/health` reports tool availability.
- **Live capture control** — start/stop capture separately; feed Play/Pause/Stop only affect client rendering.
- **Settings panel** — auto-refresh, scan intensity, ports scope, thresholds, feed filters, promiscuous mode, router integration.

---

## Architecture

```
network.dashboard/
├── server.js            Express + WebSocket server, REST API, capture/discovery/scan logic
├── public/
│   ├── index.html       UI shell (4 panels + modal)
│   ├── app.js           Client state, WebSocket handling, rendering
│   └── styles.css       Black glassmorphism theme
├── data/state.json      Persistent state (gitignored)
├── logs/                Per-session packet logs (gitignored)
├── research/            Design/research notes
└── memory/              Episodic project log
```

### Data flow

1. Server starts discovery (`arp-scan`) and, if `packetFeed` enabled, `tshark` capture.
2. `tshark` stdout is parsed into packets; each packet is broadcast over WebSocket (`type: 'packet'`) and optionally written to the active log stream.
3. Client `addPacket()` renders packets only when not `feedPaused`; Play/Pause/Stop control `feedPaused` only.
4. Traffic buckets aggregate every 1s and broadcast `type: 'traffic'`.
5. Discovery reruns on `refreshInterval`; devices broadcast as `type: 'devices'`.

### Logging vs. capture vs. feed

- **Capture** (`/api/capture/*`) runs `tshark`; produces packets for both the feed and (if enabled) the log.
- **Logging** (`/api/log/*`) writes packets to disk; does not start/stop capture or the feed.
- **Feed controls** (Play/Pause/Stop) only set `feedPaused` on the client; they never call the server.

---

## Platform

Built and tested on **Linux (Debian/Kali)**. Other Linux distributions should work with equivalent packages. macOS/Windows are not supported (tools like `arp-scan`, `tshark` paths differ).

### Debian/Kali dependencies

```bash
sudo apt update
sudo apt install -y nodejs npm tshark arp-scan nmap traceroute iputils-ping
```

- `nodejs`/`npm` — runtime
- `tshark` — live packet capture (optional; feed disabled without it)
- `arp-scan` — LAN discovery (falls back to nmap)
- `nmap` — discovery fallback, port scanning, CVE extraction
- `traceroute`, `ping` — per-device recon tools

---

## Install & Run

```bash
cd network.dashboard
npm install
# discovery + scanning work as your user; live capture needs root:
sudo node server.js
# or without capture:
node server.js
```

Open `http://localhost:8787` (port via `PORT` env).

### Environment variables

| Var | Default | Description |
|---|---|---|
| `PORT` | `8787` | HTTP/WebSocket port |
| `IFACE` | `wlan0` | Network interface for capture/discovery |

---

## REST API

| Method | Path | Description |
|---|---|---|
| GET | `/api/devices` | Current devices |
| GET | `/api/settings` | Settings |
| POST | `/api/settings` | Update settings |
| POST | `/api/nickname` | Set device nickname |
| POST | `/api/scan` | Port scan a device |
| POST | `/api/traceroute` | Traceroute a device |
| POST | `/api/ping` | Ping a device |
| POST | `/api/discover` | Trigger discovery |
| POST | `/api/capture/start` | Start tshark capture |
| POST | `/api/capture/stop` | Stop tshark capture |
| POST | `/api/log/start` | Start packet logging (session dir) |
| POST | `/api/log/stop` | Stop packet logging |
| GET | `/api/health` | Tool availability (tshark, arp-scan, nmap, etc.) |
| GET | `/api/alerts` | Alerts |
| GET | `/api/suspect` | Suspect events |
| POST | `/api/suspect/clear` | Clear suspect events |
| POST | `/api/alerts/clear` | Clear alerts |
| POST | `/api/router/test` | Test router URL |
| POST | `/api/router/clients` | Probe router endpoints |

### WebSocket messages

Server → client: `snapshot`, `devices`, `packet`, `traffic`, `alert`, `suspect_event`, `suspect_cleared`, `log_status`, `alerts_cleared`, `scan_progress`, `scan_result`, `traceroute_hop`, `traceroute_done`, `settings`, `capture_stopped`, `capture_error`.

---

## Development

- No build step; vanilla JS, no framework. Edit `public/*.js`/`html`/`css` and refresh.
- Server is CommonJS (`"type": "commonjs"`).
- State persists to `data/state.json`; delete to reset.
- Logs are written under `logs/<ISO-timestamp>/`.

### Conventions

- Keep capture, logging, and feed display independent (do not couple UI play/pause/stop to logging).
- Treat all captured content as untrusted; no eval of packet data.
- No secrets in repo; router credentials live only in runtime state.

---

## Security notes

- Run only on networks you own/are authorized to monitor.
- Live capture requires elevated privileges; the app degrades gracefully without them.
- Do not commit `data/state.json` or `logs/` (they may contain network metadata).

---

## License

MIT
