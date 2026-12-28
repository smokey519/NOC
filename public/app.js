const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);

const state = {
  devices: {},
  settings: {},
  alerts: [],
  suspectEvents: [],
  packets: [],
  pktCount: 0,
  captureOn: false,
  feedPaused: false,
  logging: false,
  selectedIp: null,
};

// ---------- websocket ----------
let ws;
let wsRetry = 0;
function connectWS() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(`${proto}://${location.host}`);
  ws.onopen = () => { console.log('ws open'); wsRetry = 0; };
  ws.onmessage = (e) => {
    let msg; try { msg = JSON.parse(e.data); } catch { return; }
    switch (msg.type) {
      case 'snapshot':
        state.devices = msg.devices || {};
        state.settings = msg.settings || {};
        state.alerts = msg.alerts || [];
        state.suspectEvents = msg.suspectEvents || [];
        applyAppearance();
        renderAll();
        break;
      case 'devices':
        // detect new/disconnected handled server-side; just update
        state.devices = msg.devices || state.devices;
        renderDevices();
        updateCounts();
        break;
      case 'packet':
        addPacket(msg.packet);
        break;
      case 'traffic':
        state.devices = msg.devices || state.devices;
        renderDevices();
        break;
      case 'alert':
        state.alerts.unshift(msg.alert);
        renderAlerts();
        updateCounts();
        break;
      case 'suspect_event':
        state.suspectEvents.unshift(msg.event);
        if (state.suspectEvents.length > 500) state.suspectEvents.pop();
        renderSuspect();
        break;
      case 'suspect_cleared':
        state.suspectEvents = [];
        renderSuspect();
        break;
      case 'log_status':
        state.logging = msg.logging;
        updateLogButton();
        break;
      case 'alerts_cleared':
        state.alerts = [];
        renderAlerts();
        updateCounts();
        break;
      case 'scan_progress':
        break;
      case 'scan_result':
        if (state.devices[msg.ip]) Object.assign(state.devices[msg.ip], msg.device);
        renderDevices();
        if (state.selectedIp === msg.ip) showDeviceModal(msg.ip);
        break;
      case 'traceroute_hop':
        appendTraceroute(msg.ip, msg.hop);
        break;
      case 'traceroute_done':
        if (state.devices[msg.ip]) state.devices[msg.ip]._traceroute = msg.hops;
        break;
      case 'settings':
        state.settings = msg.settings;
        applyAppearance();
        renderSettings();
        break;
      case 'capture_stopped':
        setCapture(false);
        break;
      case 'capture_error':
        console.error(msg.error);
        break;
    }
  };
  ws.onclose = () => { const d = Math.min(30000, 1000 * Math.pow(2, wsRetry++)); setTimeout(connectWS, d); };
}
connectWS();

function send(obj) { if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj)); }

// ---------- api helpers ----------
async function api(path, opts) {
  const r = await fetch(path, Object.assign({ headers: { 'Content-Type': 'application/json' } }, opts));
  return r.json();
}

function applyAppearance() {
  const s = state.settings || {};
  const root = document.documentElement;
  const map = {
    textColor: '--text',
    text2Color: '--text-2',
    titleColor: '--title-color',
    feedColor: '--feed-color',
    srcColor: '--pkt-src',
    dstColor: '--pkt-dst',
    protoColor: '--pkt-proto',
    infoColor: '--pkt-info',
    alertColor: '--alert-color',
    deviceColor: '--device-color',
    accentText: '--accent-text',
  };
  for (const [k, v] of Object.entries(map)) {
    if (v && s[k]) root.style.setProperty(v, s[k]);
  }
}

// ---------- packets ----------
function addPacket(pkt) {
  if (state.feedPaused) return;
  if (!state.settings.showArp && (pkt.proto === 'ARP' || pkt.proto === 'arp')) return;
  // feed filter
  const f = state.settings.feedFilter || 'all';
  if (f === 'suspect' && !pkt.suspect) return;
  if (f === 'system') {
    const sys = ['ARP','DNS','DHCP','ICMP','NTP','SSDP','MDNS','mDNS'];
    if (!sys.includes(pkt.proto) && !sys.includes((pkt.proto||'').toUpperCase())) return;
  }
  if (f === 'common') {
    const comm = ['HTTP','HTTPS','TCP','UDP','DNS','TLS','TLSv1.2','TLSv1.3'];
    if (!comm.includes(pkt.proto) && !comm.includes((pkt.proto||'').toUpperCase())) return;
  }
  state.packets.unshift(pkt);
  if (state.packets.length > 300) state.packets.pop();
  state.pktCount++;
  $('#pktCount').textContent = state.pktCount + ' pkts';
  const feed = $('#packetFeed');
  // throttle: drop if over cap per second
  const cap = state.settings.feedMaxPps || 15;
  const now = Date.now();
  state._pktTimes = state._pktTimes || [];
  state._pktTimes = state._pktTimes.filter(t => now - t < 1000);
  if (state._pktTimes.length >= cap) return;
  state._pktTimes.push(now);
  const row = document.createElement('div');
  row.className = 'packet-row' + (pkt.suspect ? ' suspect-row' : '');
  row.innerHTML = `
    <div>${pkt.no || ''}</div>
    <div>${pkt.ts ? parseFloat(pkt.ts).toFixed(3) : ''}</div>
    <div class="src">${pkt.src || ''}</div>
    <div class="dst">${pkt.dst || ''}${pkt.dstPort ? ':'+pkt.dstPort : ''}</div>
    <div class="proto">${pkt.proto || ''}</div>
    <div class="len">${pkt.len || ''}</div>
    <div class="info" title="${escapeHtml(pkt.descriptor ? pkt.descriptor+' | ' : '')}${escapeHtml(pkt.info||'')}${pkt.suspectReason ? ' | SUSPECT: '+escapeHtml(pkt.suspectReason) : ''}">${pkt.descriptor ? '<span class="desc">['+escapeHtml(pkt.descriptor)+']</span> ' : ''}${escapeHtml(pkt.info||'')}${pkt.suspect ? ' ⚠' : ''}</div>`;
  feed.insertBefore(row, feed.firstChild);
  while (feed.children.length > 300) feed.removeChild(feed.lastChild);
}

// ---------- alerts ----------
function renderAlerts() {
  const feed = $('#alertFeed');
  feed.innerHTML = '';
  for (const a of state.alerts) {
    const div = document.createElement('div');
    div.className = 'alert ' + (a.level === 'critical' ? 'critical' : a.level === 'warn' ? 'warn' : 'info');
    div.innerHTML = `<div class="title">${escapeHtml(a.title)}</div><div>${escapeHtml(a.detail)}</div><div class="meta">${a.ts}</div>`;
    feed.appendChild(div);
  }
  $('#alertBadge').textContent = state.alerts.length;
  $('#alertCount').textContent = state.alerts.length + ' alerts';
}

// ---------- devices ----------
function renderDevices() {
  const list = $('#deviceList');
  list.innerHTML = '';
  const ips = Object.keys(state.devices).sort((a,b) => ipNum(a)-ipNum(b));
  for (const ip of ips) {
    const d = state.devices[ip];
    const item = document.createElement('div');
    item.className = 'device-item' + (d.status === 'offline' ? ' offline' : '');
    item.dataset.ip = ip;
    const riskBadge = d.risk === 'high' ? 'crit' : d.risk === 'medium' ? 'high' : 'low';
    item.innerHTML = `
      <div class="device-row">
        <div>
          <span class="device-ip">${ip}</span>
          <span class="device-nick"><input value="${escapeAttr(d.nickname||'')}" placeholder="nickname" data-ip="${ip}" class="nick-input"/></span>
        </div>
        <div class="device-traffic">${(d.inMbps||0).toFixed(1)}↓ / ${(d.outMbps||0).toFixed(1)}↑ Mb/s</div>
      </div>
      <div class="device-details">
        ${d.vendor||'unknown vendor'} · ${d.type||'unknown'} · ${d.status} · ports: ${(d.ports||[]).length} · <span class="badge ${riskBadge}">${d.risk||'low'}</span>
        ${d.vulns && d.vulns.length ? '· vulns: '+d.vulns.length : ''}
      </div>`;
    item.addEventListener('click', (e) => {
      if (e.target.classList.contains('nick-input')) return;
      state.selectedIp = ip;
      showDeviceModal(ip);
    });
    list.appendChild(item);
  }
  // nickname inputs
  $$('.nick-input').forEach(inp => {
    inp.addEventListener('change', async (e) => {
      const ip = e.target.dataset.ip;
      const val = e.target.value;
      await api('/api/nickname', { method: 'POST', body: JSON.stringify({ ip, nickname: val }) });
      if (state.devices[ip]) state.devices[ip].nickname = val;
    });
    inp.addEventListener('click', (e) => e.stopPropagation());
  });
  updateCounts();
}

function renderSuspect() {
  const feed = document.getElementById('suspectFeed');
  if (!feed) return;
  feed.innerHTML = '';
  for (const e of state.suspectEvents) {
    const div = document.createElement('div');
    div.className = 'alert warn';
    div.innerHTML = `<div class="title">${escapeHtml(e.src)} → ${escapeHtml(e.dst)} <span class="badge high">score ${e.score}</span></div><div>${escapeHtml(e.reason)}</div><div class="meta">${e.ts} · ${escapeHtml(e.proto)}</div>`;
    feed.appendChild(div);
  }
  const b = document.getElementById('suspectBadge');
  if (b) b.textContent = state.suspectEvents.length;
}

function updateCounts() {
  const n = Object.keys(state.devices).length;
  $('#deviceCount').textContent = n + ' devices';
  $('#devCount2').textContent = n;
}

// ---------- settings ----------
function renderSettings() {
  const s = state.settings;
  const panel = $('#settingsPanel');
  const rows = [
    { key: 'autoRefresh', label: 'Auto-refresh discovery', type: 'toggle' },
    { key: 'refreshInterval', label: 'Refresh interval (s)', type: 'number' },
    { key: 'newDeviceAlert', label: 'New device notifications', type: 'toggle' },
    { key: 'disconnectAlert', label: 'Disconnect notifications', type: 'toggle' },
    { key: 'suspiciousAlert', label: 'Suspicious traffic alerts', type: 'toggle' },
    { key: 'packetFeed', label: 'Live packet feed', type: 'toggle' },
    { key: 'scanIntensity', label: 'Scan intensity', type: 'select', opts: ['light','normal','aggressive'] },
    { key: 'defaultPorts', label: 'Default ports', type: 'select', opts: ['top-100','top-1000','full'] },
    { key: 'tracerouteMaxHops', label: 'Traceroute max hops', type: 'number' },
    { key: 'alertThresholdMbps', label: 'Alert threshold (Mb/s)', type: 'number' },
    { key: 'feedMaxPps', label: 'Feed max packets/sec', type: 'number' },
    { key: 'feedFilter', label: 'Feed filter', type: 'select', opts: ['all','common','system','suspect'] },
    { key: 'showArp', label: 'Show ARP packets in feed', type: 'toggle' },
    { key: 'promiscuous', label: 'Promiscuous capture', type: 'toggle' },
  ];
  panel.innerHTML = '';
  for (const r of rows) {
    const div = document.createElement('div');
    div.className = 'setting-row';
    let control = '';
    if (r.type === 'toggle') {
      control = `<div class="toggle ${s[r.key] ? 'on' : ''}" data-key="${r.key}"></div>`;
    } else if (r.type === 'number') {
      control = `<input class="setting-input" type="number" data-key="${r.key}" value="${s[r.key]}">`;
    } else if (r.type === 'select') {
      control = `<select class="setting-input" data-key="${r.key}">${r.opts.map(o=>`<option ${s[r.key]===o?'selected':''}>${o}</option>`).join('')}</select>`;
    }
    div.innerHTML = `<div class="setting-label">${r.label}</div>${control}`;
    panel.appendChild(div);
  }
  // router integration section
  const asec = document.createElement('div');
  asec.style.marginTop = '10px';
  const colorRows = [
    { key: 'textColor', label: 'Base text' },
    { key: 'text2Color', label: 'Secondary text' },
    { key: 'titleColor', label: 'Titles' },
    { key: 'feedColor', label: 'Packet feed text' },
    { key: 'srcColor', label: 'Packet source' },
    { key: 'dstColor', label: 'Packet destination' },
    { key: 'protoColor', label: 'Protocol' },
    { key: 'infoColor', label: 'Packet info' },
    { key: 'alertColor', label: 'Alerts text' },
    { key: 'deviceColor', label: 'Device list text' },
    { key: 'accentText', label: 'Accent text' },
  ];
  asec.innerHTML = `
    <div style="font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:var(--text-3);margin:8px 0 4px">Appearance (text colors)</div>
    ${colorRows.map(r => `<div class="setting-row"><div class="setting-label">${r.label}</div><input class="setting-input" type="color" data-key="${r.key}" value="${escapeAttr(state.settings[r.key] || '#ffffff')}"></div>`).join('')}`;
  panel.appendChild(asec);

  const rsec = document.createElement('div');
  rsec.style.marginTop = '10px';
  rsec.innerHTML = `
    <div style="font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:var(--text-3);margin:8px 0 4px">Router Integration</div>
    <div class="setting-row"><div class="setting-label">Router URL</div><input class="setting-input" style="width:150px" data-key="routerUrl" value="${escapeAttr(s.routerUrl||'')}"></div>
    <div class="setting-row"><div class="setting-label">Username</div><input class="setting-input" style="width:150px" data-key="routerUser" value="${escapeAttr(s.routerUser||'')}"></div>
    <div class="setting-row"><div class="setting-label">Password</div><input class="setting-input" type="password" style="width:150px" data-key="routerPass" value="${escapeAttr(s.routerPass||'')}"></div>
    <div class="modal-actions" style="margin-top:8px">
      <button class="btn" id="btnRouterTest">Test Router</button>
      <button class="btn primary" id="btnRouterClients">Fetch Clients</button>
    </div>
    <div class="traceroute-out" id="routerOut" style="margin-top:8px;max-height:160px;display:none"></div>`;
  panel.appendChild(rsec);
  rsec.querySelectorAll('.setting-input').forEach(inp => {
    inp.addEventListener('change', () => {
      const key = inp.dataset.key;
      state.settings[key] = inp.value;
      pushSettings();
    });
  });
  const brt = document.getElementById('btnRouterTest');
  const brc = document.getElementById('btnRouterClients');
  if (brt) brt.addEventListener('click', async () => {
    const out = document.getElementById('routerOut'); out.style.display='block'; out.textContent='testing...';
    const r = await api('/api/router/test', { method:'POST' });
    out.textContent = JSON.stringify(r, null, 2);
  });
  if (brc) brc.addEventListener('click', async () => {
    const out = document.getElementById('routerOut'); out.style.display='block'; out.textContent='fetching...';
    const r = await api('/api/router/clients', { method:'POST' });
    out.textContent = JSON.stringify(r, null, 2);
  });

  // wire
  panel.querySelectorAll('.toggle').forEach(t => {
    t.addEventListener('click', () => {
      const key = t.dataset.key;
      state.settings[key] = !state.settings[key];
      t.classList.toggle('on');
      pushSettings();
    });
  });
  panel.querySelectorAll('input[type="color"]').forEach(inp => {
    inp.addEventListener('input', () => {
      const key = inp.dataset.key;
      state.settings[key] = inp.value;
      applyAppearance();
    });
  });
}

function pushSettings() {
  api('/api/settings', { method: 'POST', body: JSON.stringify(state.settings) });
}

// ---------- modal ----------
function showDeviceModal(ip) {
  const d = state.devices[ip];
  if (!d) return;
  state.selectedIp = ip;
  $('#modalTitle').textContent = (d.nickname || ip) + '  ·  ' + ip;
  $('#modalSub').textContent = (d.vendor||'') + ' · ' + (d.type||'') + ' · ' + (d.status||'');
  const ports = (d.ports||[]).map(p => `<span class="port-chip open">${p.port}/${p.proto} ${p.service||''}</span>`).join('') || '<span style="color:var(--text-3)">none scanned</span>';
  const vulns = (d.vulns||[]).join(', ') || 'none';
  $('#modalContent').innerHTML = `
    <div class="modal-section">
      <h3>Device Info</h3>
      <div class="modal-row"><span class="k">IP</span><span class="v">${ip}</span></div>
      <div class="modal-row"><span class="k">MAC</span><span class="v">${d.mac||'—'}</span></div>
      <div class="modal-row"><span class="k">Vendor</span><span class="v">${d.vendor||'—'}</span></div>
      <div class="modal-row"><span class="k">Hostname</span><span class="v">${d.hostname||'—'}</span></div>
      <div class="modal-row"><span class="k">Type</span><span class="v">${d.type||'—'}</span></div>
      <div class="modal-row"><span class="k">OS Hint</span><span class="v">${d.osHint||'—'}</span></div>
      <div class="modal-row"><span class="k">Status</span><span class="v">${d.status||'—'}</span></div>
      <div class="modal-row"><span class="k">Risk</span><span class="v">${d.risk||'—'}</span></div>
      <div class="modal-row"><span class="k">Traffic</span><span class="v">${(d.inMbps||0).toFixed(2)}↓ / ${(d.outMbps||0).toFixed(2)}↑ Mb/s</span></div>
      <div class="modal-row"><span class="k">Vulns</span><span class="v">${vulns}</span></div>
    </div>
    <div class="modal-section">
      <h3>Open Ports</h3>
      <div class="port-list">${ports}</div>
    </div>
    <div class="modal-section">
      <h3>Remote Endpoints (observed)</h3>
      <div class="traceroute-out" style="max-height:120px">${Object.keys(d.remoteEndpoints||{}).length ? Object.entries(d.remoteEndpoints).map(([ip,n])=>ip+' ('+n+' pkts)').join('\\n') : 'none observed'}</div>
    </div>
    <div class="modal-section">
      <h3>Actions</h3>
      <div class="modal-actions">
        <button class="btn primary" onclick="doScan('${ip}')">Port Scan</button>
        <button class="btn" onclick="doTrace('${ip}')">Traceroute</button>
        <button class="btn" onclick="doPing('${ip}')">Ping</button>
      </div>
    </div>
    <div class="modal-section" id="traceSection" style="display:none">
      <h3>Traceroute</h3>
      <div class="traceroute-out" id="traceOut"></div>
    </div>
  `;
  $('#modalBackdrop').classList.add('open');
}
window.doScan = (ip) => {
  api('/api/scan', { method: 'POST', body: JSON.stringify({ ip, intensity: state.settings.scanIntensity }) });
};
window.doTrace = (ip) => {
  $('#traceSection').style.display = 'block';
  $('#traceOut').textContent = 'tracing...';
  api('/api/traceroute', { method: 'POST', body: JSON.stringify({ ip }) });
};
window.doPing = async (ip) => {
  const r = await api('/api/ping', { method: 'POST', body: JSON.stringify({ ip }) });
  $('#traceSection').style.display = 'block';
  $('#traceOut').textContent = r.output || 'no output';
};
window.appendTraceroute = (ip, line) => {
  if (state.selectedIp !== ip) return;
  const el = $('#traceOut');
  if (el) { el.textContent += line + '\n'; el.scrollTop = el.scrollHeight; }
};
$('#modalBackdrop').addEventListener('click', (e) => {
  if (e.target.id === 'modalBackdrop') $('#modalBackdrop').classList.remove('open');
});

// ---------- viz (D3 hierarchical tree) ----------
let svg, g, zoom, simulation;
function initViz() {
  const svgEl = d3.select('#viz');
  const rect = svgEl.node().getBoundingClientRect();
  svg = svgEl.attr('width', rect.width).attr('height', rect.height);
  g = svg.append('g');
  zoom = d3.zoom().scaleExtent([0.3, 3]).on('zoom', (ev) => g.attr('transform', ev.transform));
  svg.call(zoom);
}
window.addEventListener('resize', () => {
  if (!svg) return;
  const rect = svg.node().getBoundingClientRect();
  svg.attr('width', rect.width).attr('height', rect.height);
});

function renderViz() {
  if (!svg) initViz();
  g.selectAll('*').remove();
  const devices = state.devices;
  const ips = Object.keys(devices);
  if (ips.length === 0) return;
  // find gateway
  const gwIp = ips.find(ip => devices[ip].type === 'gateway' || ip.endsWith('.1')) || ips[0];
  // build hierarchy: gateway -> hosts
  const root = { name: gwIp, ip: gwIp, children: [] };
  for (const ip of ips) {
    if (ip === gwIp) continue;
    root.children.push({ name: ip, ip, children: [] });
  }
  const hierarchy = d3.hierarchy(root);
  const treeLayout = d3.tree().size([svg.node().getBoundingClientRect().width - 80, svg.node().getBoundingClientRect().height - 80]);
  const treeData = treeLayout(hierarchy);

  // links
  g.selectAll('.link')
    .data(treeData.links())
    .enter().append('path')
    .attr('class', 'link')
    .attr('fill', 'none')
    .attr('stroke', 'rgba(124,140,255,0.25)')
    .attr('stroke-width', 1.5)
    .attr('d', d3.linkVertical().x(d => d.x + 40).y(d => d.y + 40));

  // nodes
  const node = g.selectAll('.node')
    .data(treeData.descendants())
    .enter().append('g')
    .attr('class', 'node')
    .attr('transform', d => `translate(${d.x + 40},${d.y + 40})`)
    .style('cursor', 'pointer')
    .on('click', (ev, d) => { state.selectedIp = d.data.ip; showDeviceModal(d.data.ip); });

  node.append('circle')
    .attr('r', d => d.depth === 0 ? 16 : 10)
    .attr('fill', d => {
      const dev = devices[d.data.ip];
      if (!dev) return '#7c8cff';
      if (dev.status === 'offline') return '#444';
      if (dev.risk === 'high') return '#ff4d6d';
      if (dev.risk === 'medium') return '#ff8a3d';
      return d.depth === 0 ? '#5eead4' : '#7c8cff';
    })
    .attr('stroke', 'rgba(255,255,255,0.3)')
    .attr('stroke-width', 1.5);

  node.append('text')
    .attr('dy', d => d.depth === 0 ? -22 : 22)
    .attr('text-anchor', 'middle')
    .attr('fill', '#e6e8f2')
    .attr('font-size', 10)
    .attr('font-family', 'JetBrains Mono, monospace')
    .text(d => {
      const dev = devices[d.data.ip];
      const nick = dev && dev.nickname ? dev.nickname : '';
      return nick ? nick : d.data.ip.split('.').pop();
    });
}

// viz removed


// ---------- actions ----------
$('#btnDiscover').addEventListener('click', () => api('/api/discover', { method: 'POST' }));
$('#btnClearAlerts').addEventListener('click', () => api('/api/alerts/clear', { method: 'POST' }));
function updateLogButton() {
  const btn = $('#btnLog');
  if (!btn) return;
  if (state.logging) { btn.textContent = 'Stop Log'; btn.classList.remove('primary'); btn.classList.add('danger'); }
  else { btn.textContent = 'Start Log'; btn.classList.add('primary'); btn.classList.remove('danger'); }
}
$('#btnLog').addEventListener('click', async () => {
  if (state.logging) {
    await api('/api/log/stop', { method: 'POST' });
  } else {
    await api('/api/log/start', { method: 'POST' });
  }
});
$('#btnPlay').addEventListener('click', () => { state.feedPaused = false; });
$('#btnPause').addEventListener('click', () => { state.feedPaused = true; });
$('#btnStop').addEventListener('click', () => { state.feedPaused = true; });
function setCapture(on) {
  state.captureOn = on;
  const btn = $('#btnCapture');
  const dot = $('#captureDot');
  const st = $('#captureStatus');
  if (on) { btn.textContent = 'Stop Capture'; btn.classList.remove('primary'); btn.classList.add('danger'); dot.classList.remove('off'); st.textContent = 'capturing'; }
  else { btn.textContent = 'Start Capture'; btn.classList.add('primary'); btn.classList.remove('danger'); dot.classList.add('off'); st.textContent = 'capture idle'; }
}

// ---------- init ----------
// tab switching for alerts/suspect
document.addEventListener('DOMContentLoaded', () => {
  const ta = document.getElementById('tabAlerts');
  const ts = document.getElementById('tabSuspect');
  const af = document.getElementById('alertFeed');
  const sf = document.getElementById('suspectFeed');
  if (ta && ts && af && sf) {
    ta.addEventListener('click', () => { af.style.display='block'; sf.style.display='none'; });
    ts.addEventListener('click', () => { af.style.display='none'; sf.style.display='block'; renderSuspect(); });
  }
});

function renderAll() {
  renderDevices();
  renderAlerts();
  renderSettings();
  updateCounts();
}
setTimeout(() => {}, 200);

function ipNum(ip) { return ip.split('.').reduce((a,b)=>a*256+parseInt(b),0); }
function escapeHtml(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
function escapeAttr(s) { return String(s).replace(/"/g,'&quot;'); }
