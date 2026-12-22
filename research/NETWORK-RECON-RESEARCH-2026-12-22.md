# Network Recon & SOC Dashboard Research — 2026-12-22

## Scope
Home-network SOC dashboard: device discovery, per-device traffic, live packet feed (Wireshark-like), suspicious-traffic alerts, traceroute, process-to-destination visibility, open-port scanning, device fingerprinting via open-source databases, Wi-Fi vulnerability flagging.

## Trending open-source projects surveyed (2026)
- **NetProbe IR** (cumakurt/netprobe-ir) — Linux host forensics + process-to-network correlation chain `packet → flow → socket → PID → executable → user/cgroup → protocol → anomaly → PCAP`. Embedded web UI, WebSocket telemetry, explainable anomaly rules, rotating PCAPNG flight recorder. v1.0.0: interactive investigation graph (canvas zoom/pan/multi-select), dynamic assets, notification management (SMTP/Telegram, encrypted secrets), real live IN/OUT traffic buckets (1s, downsampled 1m/5m/15m/1h/24h), drill-down hash routes.
- **HomeNetGuard** (codewithserr/homenetguard) — Python/Scapy home monitor; threat detection (port scans, floods, beaconing, ARP spoof, DNS tunneling, blacklisted IPs); offline MaxMind GeoLite2; dark SOC dashboard Chart.js + Leaflet; SQLite; MITRE ATT&CK mapping; JA3/JA3S; ML Isolation Forest; firewall integration; 190 pytest tests.
- **wifi-network-mapper** (leptokaria) — ARP sweep + nmap, OUI vendor, randomized-MAC detection, mDNS/SSDP/NetBIOS, DHCP fingerprinting, device types, topology tree, Wi-Fi security (open/WEP/WPA1), CVEs via vulners, new-device + ARP-spoof alerts, ntfy/Telegram, web dashboard + history, systemd/Docker sensor.
- **Loki Vigilant** (fxspeiser) — passive discovery (DHCP/mDNS/SSDP/NetBIOS/ARP) + active (ARP table + nmap), classification via DHCP fingerprint (option 55/60), mDNS service hints, OUI (~40k manuf), OS fingerprint, HTTP/SSDP banners, CVE via vulners, stealth nmap SYN scan, multi-sink notifications with dedup/rate-limit/quiet hours, unified AsyncSniffer fan-out (no /dev/bpf exhaustion), REST API for AI agents.
- **Leetha** (tjnull/leetha) — passive fingerprinting; 17 upstream feeds (Huginn DHCP 460K, AppleDB, Satori, p0f, Rapid7 Recog, JA3/JA4, IEEE OUI 59K); 315 active probe plugins; 30 protocol banner matchers; real-time web dashboard with topology + attack surface. CC0 open device fingerprint database initiative (tarsier).
- **Cerberus** (CerberusNetSec) — syslog/NetFlow threat detection, MITRE ATT&CK matrix dashboard, topology from SNMP, multi-site central console.
- **ThreatLens** (RaKa8904) — passive Zeek ingest, 3 sliding windows (10s/60s/300s) Redis sorted sets, 6 ML engines, ClickHouse OLAP, React 18 + Vite + Tailwind + Recharts + Framer Motion, hierarchical incident clusters, slide-over forensic dossiers.
- **Tarsier** (kapoordeepanshu) — Suricata eve.json analyser; open CC0 device fingerprint database (oui.tsv 52,843, fingerprints.tsv, ports.tsv, ja4.tsv empty by design); provenance rule (no Fingerbank ODbL copy).
- **NetFusion** (The-Creator-Of-Tech) — ReactFlow attack topology + UTKG, AI investigation copilot (Groq/Anthropic), Nmap + threat intel (AbuseIPDB/VirusTotal/OTX/NVD/EPSS), case/playbook engine, TipTap journal, PDF reports.
- **MarlinSpike** (eris-ot) — passive OT/ICS PCAP analysis, topology + Purdue levels, vendor fingerprinting, MITRE ATT&CK, multi-lens relational graph (Comms/Findings/IOC/ATT&CK/Baseline/Peers), slide-up drawer with 7 tabbed tables.
- **Sniffox** (Syn2Much) — browser-based sniffer, Go backend embedded UI, 24 protocols, 3D Three.js network graph, threat intel MITRE + IOC + risk scores, JA3.
- **vvvv** (joachimhodana) — Go core + Next.js, Wireshark-style display filters, TCP stream reassembly/follow.
- **webshark** (QXIP) — 100% WASM Wireshark in browser (4.4.5), sharkd-free, SSE live-follow growing files.
- **bandwidth-monitor** (awlx) — Go, per-interface rates, top talkers, conntrack, traceroute, DNS comparison, latency, GeoIP, embedded UI.
- **traceroute-globe** (nnnnnnnnnke) — 3D night globe traceroute with AS path, submarine cables, terrestrial fibre, RTT efficiency; SSE live mode.
- **L0p4Map** (HaxL0p4) — continuous monitoring, new-device alerts, SNMP polling, traceroute routed subnets, TTL OS hint, role detection, nmap SYN/UDP/OS/service/CVE, traffic analyzer, ICMP traceroute.
- **EmbedXPL-Forge** — 2800+ modules, 700+ CVEs, 114 vendors, 7 custom NSE scripts (camera fingerprint, IoT CVE check), T0-T5 timing.
- **net-audit-scanner / netascan** (jorgealonsodev) — NVD CVE enrichment, OUI (Wireshark manuf), SNMP/mDNS, default-credential testing (SecLists ~2800 pairs), MacVendors API.
- **oem-network-scanner** (cleasaji) — banner grabbing + OUI + CVE mapping + default creds + JSON/HTML report.
- **CyberRegis** (Kathan2004) — analyst console: domain recon, IP intel, PCAP, port/vuln scan, HTTP headers, email auth, IOC, CVE, scheduled monitoring, AI chat.
- **AegisAgent SOC Design System** — evidence-over-ornament, 4 surface layers, OKLCH tokens, compact density (28px rows), severity/trust ramps reserved, motion functional only, WCAG AA.

## Design principles adopted
- Black aesthetic (surface-app near-black, panels elevated), glassmorphism (backdrop-blur 18-24px, rgba fills, hairline borders, inset highlights).
- Evidence over ornament; severity colors reserved for meaning.
- Compact density; monospace data (JetBrains Mono), Inter UI.
- 4 top panels (packet feed, alerts, devices, settings) + full-width topology below.
- Interactive D3 hierarchical tree (gateway → hosts), selectable nodes → glassmorphism modal with details + recon tools.
- Editable persistent nicknames.
- Auto-refresh, new/disconnected device notifications, dedicated alert box.
- Live IN/OUT traffic per device with 1s buckets.

## Device fingerprinting open databases
- IEEE OUI (manuf) ~40-59k entries, Wireshark manuf file.
- MacVendors API (no key).
- Tarsier CC0 fingerprint database (oui.tsv 52,843 + overrides + fingerprints.tsv + ports.tsv).
- Huginn DHCP vendors/combinations, AppleDB, Satori, p0f, Rapid7 Recog, JA3/JA4.
- NVD CVE API (cached), vulners NSE.
- MaxMind GeoLite2 (offline).

## Fingerprinting strategy for this dashboard
1. ARP scan → IP + MAC.
2. OUI vendor lookup (embedded Wireshark manuf, fallback hardcoded).
3. Reverse DNS + mDNS/SSDP/NetBIOS hostnames.
4. nmap -sV -O + vulners for port/CVE/OS.
5. DHCP fingerprint (option 55/60) if passively captured.
6. Type classification heuristics (vendor + hostname + ports + OS).

## Implementation decisions
- Stack: Node.js/Express + WebSocket (ws) backend; vanilla HTML/CSS/JS + D3 v7 frontend. No build step.
- Backend shells out to arp-scan, nmap, traceroute, tshark, ping. Requires root/CAP_NET_RAW for capture; graceful degradation when unavailable.
- State persisted to data/state.json (nicknames, settings, devices, alerts).
- Live capture: tshark fields stream → WebSocket packet events; 1s traffic aggregation buckets per IP.
- Port scan on demand (nmap) with intensity presets.
- Topology: D3 tree layout gateway→hosts, color by risk/status.
- Modal glassmorphism with device info + port scan/traceroute/ping buttons.

## Security/ethics
- Authorized use only on owned networks. Legal notice included. No unauthorized targeting.
- No secrets logged; state file local only.

## Limitations
- Live capture requires elevated privileges; without, discovery + scanning still work.
- CVE matches version-based (verify before acting).
- Heuristic type/OS detection; --deep scans improve accuracy.
- Not a substitute for professional assessment.
EOF
echo done