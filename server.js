const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const { spawn, exec } = require('child_process');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 8787;
const DATA_DIR = path.join(__dirname, 'data');
const LOGS_DIR = path.join(__dirname, 'logs');
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const IFACE = process.env.IFACE || 'wlan0';

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

const clients = new Set();
wss.on('connection', (ws) => {
  clients.add(ws);
  ws.on('close', () => clients.delete(ws));
  // send current state snapshot
  ws.send(JSON.stringify({ type: 'snapshot', devices: devices, settings: settings, alerts: alerts, suspectEvents: suspectEvents }));
});

function broadcast(obj) {
  const msg = JSON.stringify(obj);
  for (const c of clients) {
    if (c.readyState === WebSocket.OPEN) c.send(msg);
  }
}

// ---------- state ----------
let devices = {}; // ip -> device object
let settings = {
  autoRefresh: true,
  refreshInterval: 30,
  newDeviceAlert: true,
  disconnectAlert: true,
  suspiciousAlert: true,
  packetFeed: true,
  scanIntensity: 'normal', // light/normal/aggressive
  defaultPorts: 'top-1000',
  tracerouteMaxHops: 30,
  trafficWindow: 60,
  alertThresholdMbps: 50,
  feedMaxPps: 15,
  showArp: false,
  promiscuous: true,
  // appearance (text colors)
  textColor: '#e6e8f2',
  text2Color: '#a8adcc',
  titleColor: '#e6e8f2',
  feedColor: '#e6e8f2',
  srcColor: '#5eead4',
  dstColor: '#7c8cff',
  protoColor: '#ffd166',
  infoColor: '#a8adcc',
  alertColor: '#e6e8f2',
  deviceColor: '#e6e8f2',
  accentText: '#7c8cff',
  routerUrl: 'http://192.168.2.1',
  routerUser: '',
  routerPass: '',
};
let alerts = []; // {id, ts, level, title, detail}
let suspectEvents = []; // {id, ts, src, dst, proto, reason, score}
let logging = false;
let logSession = null;
let logStream = null;
let nicknameMap = {};

function loadState() {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const raw = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
      nicknameMap = raw.nicknames || {};
      settings = Object.assign(settings, raw.settings || {});
      if (raw.devices) devices = raw.devices;
      // drop non-LAN / broadcast entries from persisted state
      for (const ip of Object.keys(devices)) { if (!isLocalIp(ip)) delete devices[ip]; }
      for (const ip of Object.keys(nicknameMap)) { if (!isLocalIp(ip)) delete nicknameMap[ip]; }
    }
  } catch (e) { console.error('loadState', e.message); }
}
function saveState() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(STATE_FILE, JSON.stringify({ nicknames: nicknameMap, settings, devices }, null, 2));
  } catch (e) { console.error('saveState', e.message); }
}
loadState();

function pushAlert(level, title, detail) {
  const a = { id: Date.now() + Math.random(), ts: new Date().toISOString(), level, title, detail };
  alerts.unshift(a);
  if (alerts.length > 200) alerts = alerts.slice(0, 200);
  broadcast({ type: 'alert', alert: a });
  saveState();
}

// ---------- device model ----------
function isLocalIp(ip) {
  // only treat RFC1918 / configured subnet hosts as LAN devices
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return false;
  const parts = ip.split('.').map(Number);
  // exclude network and broadcast addresses
  if (parts[3] === 0 || parts[3] === 255) return false;
  // exclude multicast
  if (parts[0] >= 224 && parts[0] <= 239) return false;
  if (ip.startsWith('192.168.')) return true;
  if (ip.startsWith('10.')) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip)) return true;
  return false;
}

function isSafeUrl(u) {
  if (typeof u !== 'string') return false;
  try { const parsed = new URL(u); return parsed.protocol === 'http:' || parsed.protocol === 'https:'; }
  catch (e) { return false; }
}
function isSafeCred(s) {
  return typeof s === 'string' && !/[;&|`$(){}<>\s"']/.test(s);
}
function isSafeIp(ip) {
  return typeof ip === 'string' && /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip) &&
    ip.split('.').every(o => { const n = +o; return n >= 0 && n <= 255; });
}
function ensureDevice(ip) {
  if (!isSafeIp(ip)) return null;
  if (!devices[ip]) {
    devices[ip] = {
      ip, nickname: nicknameMap[ip] || '',
      mac: '', vendor: '', hostname: '', type: 'unknown',
      status: 'online', firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(),
      connectedFor: 0, ports: [], osHint: '', risk: 'low', vulns: [],
      inMbps: 0, outMbps: 0, inBytes: 0, outBytes: 0, packets: 0,
      trafficHistory: [], remoteEndpoints: {},
    };
  }
  devices[ip].lastSeen = new Date().toISOString();
  devices[ip].status = 'online';
  if (nicknameMap[ip]) devices[ip].nickname = nicknameMap[ip];
  return devices[ip];
}

// ---------- discovery ----------
let discoveryTimer = null;
function detectSubnet() {
  try {
    const r = require('child_process').execSync(`ip -4 addr show ${IFACE} 2>/dev/null`).toString();
    const m = r.match(/inet (\d+\.\d+\.\d+)\.\d+\/\d+/);
    if (m) return m[1] + '.0/24';
  } catch (e) {}
  return '192.168.2.0/24';
}
function detectGateway() {
  try {
    const r = require('child_process').execSync('ip route show default 2>/dev/null').toString();
    const m = r.match(/default via (\d+\.\d+\.\d+\.\d+)/);
    return m ? m[1] : '';
  } catch (e) { return ''; }
}
function runDiscovery() {
  const gw = detectGateway();
  exec(`arp-scan --localnet 2>/dev/null`, { timeout: 30000 }, (err, stdout) => {
    let found = new Set();
    let parsed = false;
    const lines = stdout.split('\n');
    for (const line of lines) {
      const m = line.match(/^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s*(.*)$/);
      if (m) { parsed = true; handleHost(m[1], m[2], m[3].trim(), found); }
    }
    if (!parsed) {
      exec(`nmap -sn ${detectSubnet()} 2>/dev/null`, { timeout: 60000 }, (e2, out2) => {
        parseNmapDiscovery(out2, found);
        finalizeDiscovery(found, gw);
      });
      return;
    }
    finalizeDiscovery(found, gw);
  });
}
function handleHost(ip, mac, vendor, found) {
  if (!isLocalIp(ip)) return;
  found.add(ip);
  const d = ensureDevice(ip);
  if (mac) d.mac = mac;
  if (vendor) d.vendor = vendor;
  if (!d.type || d.type === 'unknown') d.type = guessType(d);
}

function parseNmapDiscovery(out, found) {
  const blocks = out.split(/Nmap scan report for /);
  for (const b of blocks) {
    const ipm = b.match(/^(\S+)/);
    if (!ipm) continue;
    const ip = ipm[1].replace(/[()]/g, '');
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip)) continue;
    if (!isLocalIp(ip)) continue;
    found.add(ip);
    const d = ensureDevice(ip);
    const mm = b.match(/MAC Address: ([0-9A-Fa-f:]{17})\s*\(([^)]*)\)/);
    if (mm) { d.mac = mm[1]; if (mm[2]) d.vendor = mm[2]; }
    if (!d.type || d.type === 'unknown') d.type = guessType(d);
  }
}

function finalizeDiscovery(found, gw) {
  if (gw && devices[gw]) { devices[gw].type = 'gateway'; devices[gw].nickname = devices[gw].nickname || 'Gateway'; }
  for (const ip of Object.keys(devices)) {
    if (!found.has(ip) && ip !== '127.0.0.1') {
      if (devices[ip].status === 'online') {
        devices[ip].status = 'offline';
        if (settings.disconnectAlert) pushAlert('warn', 'Device disconnected', `${ip} (${devices[ip].nickname || 'unknown'}) went offline`);
      }
    }
  }
  for (const ip of found) {
    const d = devices[ip];
    const age = Date.now() - new Date(d.firstSeen).getTime();
    if (age < 8000 && settings.newDeviceAlert && !d._announced) {
      pushAlert('info', 'New device detected', `${ip} ${d.vendor ? '(' + d.vendor + ')' : ''} joined the network`);
    }
    d._announced = true;
  }
  broadcast({ type: 'devices', devices });
  saveState();
  // reverse dns
  for (const ip of Object.keys(devices)) {
    exec(`getent hosts ${ip} 2>/dev/null || true`, (e, out) => {
      const parts = out.trim().split(/\s+/);
      if (parts.length >= 2 && parts[1] && devices[ip]) devices[ip].hostname = parts[1];
    });
  }
}

function guessType(d) {
  const v = (d.vendor || '').toLowerCase();
  const ip = d.ip;
  if (ip.endsWith('.1')) return 'gateway';
  if (v.includes('apple')) return 'phone/laptop';
  if (v.includes('samsung') || v.includes('xiaomi') || v.includes('huawei')) return 'phone';
  if (v.includes('intel') || v.includes('dell') || v.includes('lenovo') || v.includes('hp')) return 'computer';
  if (v.includes('raspberry') || v.includes('espressif')) return 'iot';
  if (v.includes('amazon') || v.includes('google')) return 'smart-device';
  return 'unknown';
}

// ---------- port scan ----------
function portScan(ip, intensity) {
  const d = ensureDevice(ip);
  d.scanStatus = 'running';
  broadcast({ type: 'scan_progress', ip, stage: 'starting' });
  const ports = intensity === 'light' ? '--top-ports 100' : intensity === 'aggressive' ? '-p 1-65535' : '--top-ports 1000';
  const scripts = intensity === 'aggressive' ? '--script vulners,http-title,ssl-cert' : '--script banner';
  const cmd = `nmap -sS -sV -O ${ports} ${scripts} -T4 ${ip} 2>/dev/null`;
  broadcast({ type: 'scan_progress', ip, stage: 'scanning', cmd });
  exec(cmd, { timeout: 300000, maxBuffer: 10*1024*1024 }, (err, stdout) => {
    const openPorts = [];
    const lines = stdout.split('\n');
    let osHint = '';
    for (const l of lines) {
      const pm = l.match(/^(\d+)\/(tcp|udp)\s+open\s+(\S+)\s*(.*)$/);
      if (pm) openPorts.push({ port: +pm[1], proto: pm[2], service: pm[3], version: pm[4].trim() });
      const om = l.match(/OS details:\s*(.*)/i) || l.match(/Aggressive OS guesses:\s*(.*)/i);
      if (om) osHint = om[1];
    }
    // vuln lines
    const vulns = [];
    for (const l of lines) {
      const vm = l.match(/CVE-\d{4}-\d+/g);
      if (vm) for (const c of vm) if (!vulns.includes(c)) vulns.push(c);
    }
    d.ports = openPorts;
    d.osHint = osHint || d.osHint;
    d.vulns = vulns;
    d.risk = vulns.length > 0 ? 'high' : openPorts.length > 8 ? 'medium' : 'low';
    d.scanStatus = 'done';
    d.lastScan = new Date().toISOString();
    broadcast({ type: 'scan_result', ip, device: d });
    saveState();
    if (vulns.length) pushAlert('critical', 'Vulnerabilities found', `${ip}: ${vulns.join(', ')}`);
    // high-risk port warnings
    const risky = openPorts.filter(p => [23,21,3389,5900,2375,445,139].includes(p.port));
    if (risky.length) pushAlert('warn', 'Risky ports open', `${ip}: ${risky.map(p=>p.port).join(',')}`);
  });
}

// ---------- traceroute ----------
function traceroute(ip, cb) {
  const hops = [];
  const child = spawn('traceroute', ['-n', '-m', String(settings.tracerouteMaxHops), ip]);
  child.stdout.on('data', (data) => {
    const lines = data.toString().split('\n');
    for (const l of lines) {
      const m = l.match(/^\s*(\d+)\s+(\S+)\s+([\d.]+)\s*ms/);
      if (m) hops.push({ hop: +m[1], ip: m[2], rtt: +m[3] });
      broadcast({ type: 'traceroute_hop', ip, hop: l });
    }
  });
  child.on('close', () => { cb && cb(hops); broadcast({ type: 'traceroute_done', ip, hops }); });
  child.on('error', (e) => { broadcast({ type: 'traceroute_error', ip, error: e.message }); });
}

// ---------- process attribution (best-effort via ss) ----------
const processMap = {}; // key: proto:ip:port -> process name
const SYSTEM_SERVICES = {
  22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 67: 'DHCP', 68: 'DHCP',
  80: 'HTTP', 123: 'NTP', 443: 'HTTPS', 445: 'SMB', 5353: 'mDNS',
  3306: 'MySQL', 3389: 'RDP', 5432: 'Postgres', 6379: 'Redis', 8080: 'HTTP-alt',
  8443: 'HTTPS-alt', 9100: 'Printer', 5355: 'LLMNR',
};
const BROWSER_NAMES = ['chrome','firefox','edge','brave','opera','safari','chromium'];
const SYSTEM_NAMES = ['systemd','networkmanager','dnsmasq','avahi','sshd','cups','systemd-resolve','wpa_supplicant','dhclient','dbus'];

function refreshProcessMap() {
  exec('ss -tunap', { timeout: 5000 }, (err, stdout) => {
    if (err || !stdout) return;
    // reset
    for (const k in processMap) delete processMap[k];
    for (const line of stdout.split('\n')) {
      const m = line.match(/^(tcp|udp)\s+\S+\s+\S+\s+\S+\s+(\S+):(\d+)\s+\S+\s+users:\(\("([^"]+)"/);
      if (!m) continue;
      const proto = m[1];
      const ip = m[2].replace(/%.*/, '');
      const port = m[3];
      const name = m[4];
      processMap[proto + ':' + ip + ':' + port] = name;
    }
  });
}
setInterval(refreshProcessMap, 5000);
refreshProcessMap();

function localProcessFor(pkt) {
  const srcLocal = isLocalIp(pkt.src);
  const dstLocal = isLocalIp(pkt.dst);
  const protos = ['tcp', 'udp'];
  const tryKeys = [];
  if (srcLocal && pkt.srcPort) for (const p of protos) tryKeys.push(p + ':' + pkt.src + ':' + pkt.srcPort);
  if (dstLocal && pkt.dstPort) for (const p of protos) tryKeys.push(p + ':' + pkt.dst + ':' + pkt.dstPort);
  for (const k of tryKeys) {
    if (processMap[k]) return processMap[k];
  }
  return null;
}

function classifyPacket(pkt) {
  const port = parseInt(pkt.dstPort || pkt.srcPort || '0', 10);
  const protoUpper = (pkt.proto || '').toUpperCase();
  const SYSTEM_PROTOS = ['ARP','DNS','DHCP','ICMP','NTP','SSDP','MDNS','IGMP'];
  const service = SYSTEM_SERVICES[port] ||
    (SYSTEM_PROTOS.includes(protoUpper) ? protoUpper : (pkt.sni ? 'HTTPS' : (pkt.httpHost ? 'HTTP' : (pkt.proto || ''))));
  const proc = localProcessFor(pkt);
  let category = 'network';
  if (proc) {
    const low = proc.toLowerCase();
    if (BROWSER_NAMES.some(b => low.includes(b))) category = 'browser';
    else if (SYSTEM_NAMES.some(s => low.includes(s))) category = 'system';
    else category = 'app';
  } else if (SYSTEM_SERVICES[port] || SYSTEM_PROTOS.includes(protoUpper)) {
    category = 'system';
  }
  let descriptor = '';
  if (proc) descriptor = proc + ' (' + category + ')';
  else if (pkt.sni) descriptor = 'web/HTTPS → ' + pkt.sni;
  else if (pkt.httpHost) descriptor = 'web/HTTP → ' + pkt.httpHost;
  else if (SYSTEM_SERVICES[port]) descriptor = 'system: ' + SYSTEM_SERVICES[port];
  else if (SYSTEM_PROTOS.includes(protoUpper)) descriptor = 'system: ' + protoUpper;
  else descriptor = (pkt.proto || 'packet').toLowerCase();
  const host = pkt.sni || pkt.httpHost || '';
  return { process: proc, service, category, descriptor, host };
}

// ---------- live packet capture ----------
let captureProc = null;
let captureManual = false;
let trafficBuckets = {}; // ip -> {in: bytes, out: bytes, pkts}
let srcStats = {}; // ip -> {pkts:[ts], ports:Set, dsts:Set}
let trafficTimer = null;

function startCapture() {
  if (settings.packetFeed === false) return;
  if (captureProc) return;
  captureManual = false;
  try {
    const tsharkArgs = ['-i', IFACE, '-l', '-n'];
    if (!settings.promiscuous) tsharkArgs.push('-p');
    captureProc = spawn('tshark', tsharkArgs.concat([
      '-T', 'fields',
      '-e', 'frame.number',
      '-e', 'frame.time_epoch',
      '-e', 'ip.src',
      '-e', 'ip.dst',
      '-e', '_ws.col.Protocol',
      '-e', 'frame.len',
      '-e', '_ws.col.Info',
      '-e', 'tcp.dstport',
      '-e', 'udp.dstport',
      '-e', 'tcp.srcport',
      '-e', 'udp.srcport',
      '-e', 'tls.handshake.extensions_server_name',
      '-e', 'http.host',
      '-e', 'arp.src.proto_ipv4',
      '-e', 'arp.dst.proto_ipv4',
      '-E', 'separator=|',
    ]));
  } catch (e) {
    broadcast({ type: 'capture_error', error: e.message });
    return;
  }
  captureProc.stdout.on('data', (data) => {
    const lines = data.toString().split('\n');
    for (const line of lines) {
      if (!line.trim()) continue;
      const parts = line.split('|');
      const pkt = {
        no: parts[0], ts: parts[1], src: parts[2] || parts[13] || '', dst: parts[3] || parts[14] || '',
        proto: parts[4], len: parseInt(parts[5]) || 0, info: parts[6] || '',
        dstPort: parts[7] || parts[8] || '',
        srcPort: parts[9] || parts[10] || '',
        sni: parts[11] || '',
        httpHost: parts[12] || '',
      };
      // traffic accounting
      if (pkt.src && pkt.src !== '') {
        trafficBuckets[pkt.src] = trafficBuckets[pkt.src] || { in:0, out:0, pkts:0 };
        trafficBuckets[pkt.src].out += pkt.len;
        trafficBuckets[pkt.src].pkts++;
      }
      if (pkt.dst && pkt.dst !== '') {
        trafficBuckets[pkt.dst] = trafficBuckets[pkt.dst] || { in:0, out:0, pkts:0 };
        trafficBuckets[pkt.dst].in += pkt.len;
      }
      // suspicious heuristic + pattern recognition
      pkt.suspect = false;
      pkt.suspectReason = '';
      if (settings.suspiciousAlert) {
        const info = (pkt.info || '').toLowerCase();
        const reasons = [];
        if (info.includes('scan') || info.includes('brute')) reasons.push('scan/brute keyword');
        if (pkt.proto === 'Telnet' || pkt.proto === 'FTP') reasons.push('cleartext protocol');
        if ([23,21,3389,5900,4444,1337].includes(parseInt((pkt.dstPort||'')))) reasons.push('risky port');
        // rolling stats per src (5s window, reset sets each window)
        const now = Date.now();
        const st = srcStats[pkt.src] = srcStats[pkt.src] || { pkts:[], ports:new Set(), dsts:new Set(), windowStart: now, cooldowns:{} };
        if (now - st.windowStart > 5000) { st.pkts=[]; st.ports=new Set(); st.dsts=new Set(); st.windowStart=now; }
        st.pkts.push(now);
        if (pkt.dstPort) st.ports.add(pkt.dstPort);
        if (pkt.dst) st.dsts.add(pkt.dst);
        // cooldown helper: only emit a given reason once per 30s per src
        const cdKey = reasons.join('|') || 'x';
        // thresholds (conservative)
        if (st.pkts.length > 400) reasons.push('high packet rate ('+st.pkts.length+'/5s)');
        if (st.ports.size > 25) reasons.push('port scan pattern ('+st.ports.size+' ports)');
        if (st.dsts.size > 40) reasons.push('many destinations ('+st.dsts.size+')');
        if (reasons.length) {
          const cd = st.cooldowns || (st.cooldowns={});
          const rkey = reasons.join(';');
          if (!cd[rkey] || now - cd[rkey] > 30000) {
            cd[rkey] = now;
            pkt.suspect = true;
            pkt.suspectReason = reasons.join('; ');
            const ev = { id: Date.now()+Math.random(), ts: new Date().toISOString(), src: pkt.src, dst: pkt.dst, proto: pkt.proto, reason: pkt.suspectReason, score: reasons.length };
            suspectEvents.unshift(ev);
            if (suspectEvents.length > 200) suspectEvents = suspectEvents.slice(0,200);
            broadcast({ type: 'suspect_event', event: ev });
          }
        }
        if (info.includes('scan') || info.includes('brute') || pkt.proto === 'Telnet') {
          pushAlert('warn', 'Suspicious traffic', `${pkt.src} -> ${pkt.dst} ${pkt.proto} ${pkt.info}`);
        }
      }
const cls = classifyPacket(pkt);
      pkt.process = cls.process;
      pkt.service = cls.service;
      pkt.category = cls.category;
      pkt.descriptor = cls.descriptor;
      pkt.host = cls.host;
      if (logging && logStream) { try { logStream.write(JSON.stringify(pkt)+'\\n'); } catch(e){} }
broadcast({ type: 'packet', packet: pkt });
      // ensure device exists for src/dst
      if (pkt.src && isLocalIp(pkt.src)) {
        ensureDevice(pkt.src);
        if (pkt.dst && !isLocalIp(pkt.dst) && pkt.dst) {
          const d = devices[pkt.src];
          d.remoteEndpoints = d.remoteEndpoints || {};
          d.remoteEndpoints[pkt.dst] = (d.remoteEndpoints[pkt.dst] || 0) + 1;
        }
      }
      if (pkt.dst && isLocalIp(pkt.dst)) ensureDevice(pkt.dst);
    }
  });
  captureProc.stderr.on('data', (d) => {
    broadcast({ type: 'capture_stderr', msg: d.toString() });
  });
  captureProc.on('close', (code) => {
    captureProc = null;
    broadcast({ type: 'capture_stopped', code });
    if (settings.packetFeed && !captureManual) {
      setTimeout(() => { if (!captureProc) startCapture(); }, 2000);
    }
  });
  captureProc.on('error', (e) => {
    broadcast({ type: 'capture_error', error: e.message });
    captureProc = null;
  });
}

function stopCapture() {
  captureManual = true;
  if (captureProc) { try { captureProc.kill(); } catch(e){} captureProc = null; }
}

// traffic rate aggregation every 1s
trafficTimer = setInterval(() => {
  const now = Date.now();
  for (const ip of Object.keys(trafficBuckets)) {
    const b = trafficBuckets[ip];
    const d = devices[ip];
    if (d) {
      const inMbps = (b.in * 8) / 1e6;
      const outMbps = (b.out * 8) / 1e6;
      d.inMbps = +inMbps.toFixed(2);
      d.outMbps = +outMbps.toFixed(2);
      d.inBytes += b.in;
      d.outBytes += b.out;
      d.trafficHistory.push({ ts: now, in: d.inMbps, out: d.outMbps });
      if (d.trafficHistory.length > settings.trafficWindow) d.trafficHistory.shift();
      if (settings.alertThresholdMbps && (d.inMbps > settings.alertThresholdMbps || d.outMbps > settings.alertThresholdMbps)) {
        pushAlert('warn', 'High traffic', `${ip} in ${d.inMbps} out ${d.outMbps} Mbps`);
      }
    }
  }
  trafficBuckets = {};
  broadcast({ type: 'traffic', devices });
}, 1000);

// ---------- REST API ----------
app.get('/api/devices', (req, res) => res.json(devices));
app.get('/api/settings', (req, res) => res.json(settings));
app.post('/api/settings', (req, res) => {
  Object.assign(settings, req.body || {});
  saveState();
  broadcast({ type: 'settings', settings });
  // restart discovery timer with new interval
  if (discoveryTimer) clearInterval(discoveryTimer);
  if (settings.autoRefresh) discoveryTimer = setInterval(runDiscovery, (settings.refreshInterval || 30) * 1000);
  res.json(settings);
});
app.post('/api/nickname', (req, res) => {
  const { ip, nickname } = req.body || {};
  if (!ip) return res.status(400).json({ error: 'ip required' });
  nicknameMap[ip] = nickname || '';
  if (devices[ip]) devices[ip].nickname = nickname || '';
  saveState();
  broadcast({ type: 'devices', devices });
  res.json({ ok: true });
});
app.post('/api/scan', (req, res) => {
  const { ip, intensity } = req.body || {};
  if (!isSafeIp(ip)) return res.status(400).json({ error: 'invalid ip' });
  portScan(ip, intensity || settings.scanIntensity);
  res.json({ started: true });
});
app.post('/api/traceroute', (req, res) => {
  const { ip } = req.body || {};
  if (!isSafeIp(ip)) return res.status(400).json({ error: 'invalid ip' });
  traceroute(ip);
  res.json({ started: true });
});
app.post('/api/ping', (req, res) => {
  const { ip } = req.body || {};
  if (!isSafeIp(ip)) return res.status(400).json({ error: 'invalid ip' });
  exec(`ping -c 4 -W 2 ${ip}`, { timeout: 15000 }, (err, stdout) => {
    res.json({ output: stdout || (err && err.message) });
  });
});
app.post('/api/discover', (req, res) => { runDiscovery(); res.json({ started: true }); });
app.post('/api/capture/start', (req, res) => { startCapture(); res.json({ started: true }); });
app.post('/api/capture/stop', (req, res) => { stopCapture(); res.json({ stopped: true }); });
app.post('/api/log/start', (req, res) => {
  if (logging) return res.json({ started: false, reason: 'already logging', session: logSession });
  const ts = new Date().toISOString().replace(/[:.]/g,'-');
  const dir = path.join(LOGS_DIR, ts);
  fs.mkdirSync(dir, { recursive: true });
  // snapshot devices + fingerprints
  fs.writeFileSync(path.join(dir,'snapshot.json'), JSON.stringify({ ts: new Date().toISOString(), devices, settings }, null, 2));
  logStream = fs.createWriteStream(path.join(dir,'packets.jsonl'), { flags: 'a' });
  logging = true;
  logSession = ts;
  pushAlert('info', 'Logging started', 'Session '+ts+' -> '+dir);
  broadcast({ type: 'log_status', logging, session: logSession });
  res.json({ started: true, session: logSession, dir });
});
app.post('/api/log/stop', (req, res) => {
  if (logStream) { try { logStream.end(); } catch(e){} logStream = null; }
  logging = false;
  const sess = logSession;
  logSession = null;
  pushAlert('info', 'Logging stopped', 'Session '+sess+' saved to '+LOGS_DIR);
  broadcast({ type: 'log_status', logging, session: null });
  res.json({ stopped: true, session: sess, dir: path.join(LOGS_DIR, sess||'') });
});
app.get('/api/log/status', (req, res) => res.json({ logging, session: logSession }));
app.get('/api/health', (req, res) => {
  const has = (c) => { try { require('child_process').execSync('command -v ' + c, { stdio: 'ignore' }); return true; } catch (e) { return false; } };
  res.json({ ok: true, tools: { tshark: has('tshark'), arpScan: has('arp-scan'), nmap: has('nmap'), traceroute: has('traceroute'), ping: has('ping') } });
});
app.get('/api/alerts', (req, res) => res.json(alerts));
app.get('/api/suspect', (req, res) => res.json(suspectEvents));
app.post('/api/suspect/clear', (req, res) => { suspectEvents = []; broadcast({ type: 'suspect_cleared' }); res.json({ ok: true }); });
app.post('/api/alerts/clear', (req, res) => { alerts = []; broadcast({ type: 'alerts_cleared' }); saveState(); res.json({ ok: true }); });

// ---------- router integration (best-effort) ----------
app.post('/api/router/test', (req, res) => {
  const url = settings.routerUrl || 'http://192.168.2.1';
  if (!isSafeUrl(url)) return res.status(400).json({ error: 'invalid router url' });
  const u = settings.routerUser || '';
  const pw = settings.routerPass || '';
  if ((u && !isSafeCred(u)) || (pw && !isSafeCred(pw))) return res.status(400).json({ error: 'invalid credentials' });
  const auth = (u || pw) ? `-u ${JSON.stringify(u + ':' + pw)} ` : '';
  exec(`curl -s -m 8 -k ${auth}${JSON.stringify(url + '/')} 2>/dev/null | head -c 400`, { timeout: 12000 }, (e, out) => {
    res.json({ url, status: e ? 'error' : 'ok', snippet: (out || '').slice(0, 400), error: e && e.message });
  });
});
app.post('/api/router/clients', (req, res) => {
  const url = settings.routerUrl || 'http://192.168.2.1';
  if (!isSafeUrl(url)) return res.status(400).json({ error: 'invalid router url' });
  const u = settings.routerUser || '';
  const pw = settings.routerPass || '';
  if ((u && !isSafeCred(u)) || (pw && !isSafeCred(pw))) return res.status(400).json({ error: 'invalid credentials' });
  const auth = (u || pw) ? `-u ${JSON.stringify(u + ':' + pw)} ` : '';
  const paths = ['/api/v1/devices', '/api/devices', '/cgi-bin/get?devices', '/data/overview.json'];
  const results = {};
  let done = 0;
  for (const pt of paths) {
    exec(`curl -s -m 6 -k ${auth}${JSON.stringify(url + pt)} 2>/dev/null | head -c 600`, { timeout: 10000 }, (e, out) => {
      results[pt] = (out || '').slice(0, 600) || (e && e.message) || '';
      if (++done === paths.length) res.json({ url, results });
    });
  }
});

// ---------- startup ----------
server.listen(PORT, () => {
  console.log(`SOC dashboard listening on http://localhost:${PORT}`);
  console.log(`Interface: ${IFACE}`);
  runDiscovery();
  if (settings.autoRefresh) {
    discoveryTimer = setInterval(runDiscovery, settings.refreshInterval * 1000);
  }
  if (settings.packetFeed) {
    setTimeout(startCapture, 1500);
  }
  // restart discovery timer when interval changes handled by settings endpoint? simple: keep
});

// handle graceful shutdown
process.on('SIGINT', () => { stopCapture(); if (discoveryTimer) clearInterval(discoveryTimer); if (trafficTimer) clearInterval(trafficTimer); process.exit(); });

// apply refresh interval changes
setInterval(() => {
  // no-op placeholder
}, 60000);
module.exports = { app };
