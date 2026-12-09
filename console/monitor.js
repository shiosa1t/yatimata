// Yatimata monitor.
// Draws what the monitor service (a device-level service, `yatimata monitord`) has received and summarized
// (/api/monitor). This page can only ask it to start or stop; both are receive-only. Channels and frequencies
// cannot be given from here: the service covers only what global settings (Monitor) allow.
(function () {
  'use strict';
  var TOKEN = document.querySelector('meta[name="yatimata-token"]').content;
  var $ = function (id) { return document.getElementById(id); };
  var V = null;        // the last state read
  var busy = false;    // waiting for a start/stop reply

  function el(tag, attrs, kids) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === 'text') e.textContent = attrs[k];
      else if (k === 'cls') e.className = attrs[k];
      else if (attrs[k] != null && attrs[k] !== false) e.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { if (c) e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return e;
  }
  function ago(ms) {
    if (ms == null) return '';
    if (ms < 1500) return 'now';
    if (ms < 60000) return Math.round(ms / 1000) + ' s ago';
    return Math.round(ms / 60000) + ' min ago';
  }

  function load() {
    return fetch('api/monitor', { cache: 'no-store' }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); }).then(function (x) {
      if (!x.ok) { V = null; down(); return; }
      if (x.j.none) { V = null; none(); return; }
      V = x.j;
      render();
    }).catch(function () { V = null; down(); });
  }

  function down() {
    $('toggle').disabled = true;
    $('notice').textContent = 'Cannot reach the console server.';
  }

  // When the monitor service is not running.
  function none() {
    $('toggle').disabled = true;
    $('notice').textContent = 'The monitor service is not running. Start it with scripts/up.sh.';
    $('sources').textContent = '';
  }

  function act(path) {
    busy = true;
    $('toggle').disabled = true;
    fetch(path, { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'X-Yatimata-Token': TOKEN }, body: '{}' })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (x) { busy = false; if (!x.ok) $('notice').textContent = x.j.error || 'Request failed'; return load(); })
      .catch(function () { busy = false; $('notice').textContent = 'Cannot reach the console server.'; });
  }
  $('toggle').addEventListener('click', function () {
    if (!V || busy) return;
    act(V.running ? 'api/monitor/stop' : 'api/monitor/start');
  });

  var SRC = [['sdr', 'Spectrum · HackRF One'], ['wifi', 'Wi-Fi · adapter'], ['ble', 'BLE · HackRF One']];
  var ST = { ok: 'Receiving', paused: 'Waiting', error: 'Error', off: 'Off' };

  function render() {
    var a = V.allowed;
    var t = $('toggle');
    t.textContent = V.running ? 'Stop' : 'Start';
    var usable = a.devices.wifi || a.devices.sdr;
    t.disabled = busy || (!V.running && !usable);

    var parts = [];
    if (!usable) parts.push('No Wi-Fi adapter or HackRF One is registered in Settings.');
    else {
      if (a.sdr_rx_mhz.length) parts.push(a.sdr_rx_mhz.map(function (r) { return r[0] + '–' + r[1] + ' MHz'; }).join(', '));
      if (a.channels.length) parts.push('Wi-Fi ch ' + a.channels.join(' / ') + (a.wifi_survey ? '' : ' (own APs only)'));
      if (a.ble_adv) parts.push('BLE ch ' + (a.ble_channels.map(function (c) { return c.channel; }).join(' / ') || '—'));
      if (!a.sdr_rx_mhz.length && !a.channels.length) parts.push('No ranges set. Set them in Settings → Monitor.');
    }
    $('notice').textContent = parts.join(' · ');

    var box = $('sources');
    box.textContent = '';
    SRC.forEach(function (s) {
      var x = V.sources[s[0]];
      var state = V.running ? x.state : 'off';
      var label = V.running ? (ST[state] || state) : '';
      var why = V.running ? x.detail : '';
      if (V.running && state === 'ok' && x.ago_ms != null) why = (why ? why + ' · ' : '') + ago(x.ago_ms);
      box.appendChild(el('div', { cls: 'src ' + (state === 'ok' ? 'ok' : '') }, [el('b', { text: s[1] }), el('span', { cls: 'st', text: label }), el('span', { cls: 'why', text: why })]));
    });

    drawSpectrum();
    tableAps();
    tableBle();
  }

  function meter(frac) {
    var i = el('i');
    i.style.width = Math.round(Math.max(0, Math.min(1, frac)) * 100) + '%';
    return el('span', { cls: 'meter' }, [i]);
  }
  function head(cols) {
    return el('tr', {}, cols.map(function (c) { return el('th', { cls: c[1] || '', scope: 'col', text: c[0] }); }));
  }
  var SEC = { rsn: 'WPA2/3', wpa: 'WPA', privacy_bit_only: 'WEP', open: 'None' };

  function tableAps() {
    var tb = $('aps');
    tb.textContent = '';
    var a = V.allowed;
    $('apMeta').textContent = V.running ? String(V.aps.length) : '';
    if (!V.aps.length) {
      var why = !V.running ? '' : V.sources.wifi.state === 'off' ? V.sources.wifi.detail : 'No beacons yet.';
      tb.appendChild(el('tr', {}, [el('td', { cls: 'empty', text: why })]));
      return;
    }
    tb.appendChild(head([['SSID'], ['Ch', 'num'], ['Signal', 'num'], ['Security'], ['Beacons', 'num'], ['Seen']]));
    V.aps.forEach(function (p) {
      var name = el('td', { cls: 'name' }, [p.target ? el('span', { cls: 'tag live', text: 'Mine' }) : null, p.target ? ' ' : null, p.ssid || '(hidden)', el('br'), el('span', { cls: 'id', text: p.bssid })]);
      var sig = p.signal_dbm == null ? el('td', { cls: 'num', text: '—' }) : el('td', { cls: 'num' }, [meter((p.signal_dbm + 95) / 60), p.signal_dbm + ' dBm']);
      tb.appendChild(el('tr', { cls: (p.target ? 'target ' : '') + (p.ago_ms > 30000 ? 'old' : '') }, [
        name, el('td', { cls: 'num', text: p.channel == null ? '—' : String(p.channel) }), sig,
        el('td', { text: SEC[p.security] || p.security }), el('td', { cls: 'num', text: String(p.beacons) }), el('td', { text: ago(p.ago_ms) })
      ]));
    });
  }

  function tableBle() {
    var tb = $('ble');
    tb.textContent = '';
    $('bleMeta').textContent = V.running && V.sources.ble.state !== 'off' ? V.ble.length + ' · ' + V.ble_packets + ' packets' : '';
    if (!V.ble.length) {
      var why = !V.running ? '' : V.sources.ble.state === 'off' ? V.sources.ble.detail : 'No advertisements yet.';
      tb.appendChild(el('tr', {}, [el('td', { cls: 'empty', text: why })]));
      return;
    }
    tb.appendChild(head([['Name / address'], ['Type'], ['Ch', 'num'], ['Power', 'num'], ['Packets', 'num'], ['Seen']]));
    V.ble.forEach(function (d) {
      tb.appendChild(el('tr', { cls: d.ago_ms > 30000 ? 'old' : '' }, [
        el('td', { cls: 'name' }, [d.name || '(no name)', el('br'), el('span', { cls: 'id', text: d.addr + (d.random ? ' random' : ' public') })]),
        el('td', { cls: 'id', text: d.pdu.replace(/^ADV_/, '').replace(/_IND$/, '') }), el('td', { cls: 'num', text: String(d.channel) }),
        el('td', { cls: 'num' }, [meter((d.power_dbfs + 45) / 40), d.power_dbfs.toFixed(1) + ' dB']),
        el('td', { cls: 'num', text: String(d.packets) }), el('td', { text: ago(d.ago_ms) })
      ]));
    });
  }

  // Spectrum. Top: the latest sweep as a line. Below: history (newest row on top). One-directional ramp: black -> blue -> white.
  function ramp(t) {
    t = Math.max(0, Math.min(1, t));
    var a = [0, 0, 0], b = [76, 141, 255], c = [255, 255, 255];
    var p = t < 0.6 ? [a, b, t / 0.6] : [b, c, (t - 0.6) / 0.4];
    return 'rgb(' + [0, 1, 2].map(function (i) { return Math.round(p[0][i] + (p[1][i] - p[0][i]) * p[2]); }).join(',') + ')';
  }

  function drawSpectrum() {
    var cv = $('spec');
    var dpr = window.devicePixelRatio || 1;
    var W = cv.clientWidth, H = cv.clientHeight;
    if (cv.width !== Math.round(W * dpr) || cv.height !== Math.round(H * dpr)) { cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); }
    var g = cv.getContext('2d');
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, W, H);
    var f = V.spectrum.freqs_mhz, rows = V.spectrum.rows;
    g.font = '12px "JetBrains Mono", ui-monospace, monospace';
    g.textBaseline = 'middle';
    if (!f.length || !rows.length) {
      g.fillStyle = '#A1A1A1';
      g.textAlign = 'center';
      var s = V.sources.sdr;
      g.fillText(!V.running ? '' : s.state === 'off' ? s.detail : s.state === 'paused' ? s.detail : 'No sweep yet.', W / 2, H / 2);
      $('specMeta').textContent = '';
      return;
    }
    var L = 68, R = 12, plotH = 150, gap = 34, top = 22;
    var x0 = L, x1 = W - R, fw = f[f.length - 1] - f[0] || 1;
    var bin = f.length > 1 ? f[1] - f[0] : 1;
    var lo = f[0] - bin / 2, hi = f[f.length - 1] + bin / 2;
    var X = function (mhz) { return x0 + (mhz - lo) / (hi - lo) * (x1 - x0); };
    // The scale range comes from all rows held. The lower end is the 2nd percentile, so an occasional very low value does not stretch it.
    var all = [];
    rows.forEach(function (r) { r.db.forEach(function (v) { all.push(v); }); });
    all.sort(function (p, q) { return p - q; });
    var mn = Math.floor(all[Math.floor(all.length * 0.02)] / 10) * 10, mx = Math.ceil(all[all.length - 1] / 10) * 10;
    if (mx - mn < 20) mx = mn + 20;
    var Y = function (db) { return top + (1 - (Math.max(mn, db) - mn) / (mx - mn)) * plotH; };
    // Keep labels near the edges inside the frame so they are not clipped.
    var label = function (text, x, y) { var w = g.measureText(text).width / 2; g.fillText(text, Math.max(x0 + w, Math.min(x1 - w, x)), y); };

    // Vertical scale
    g.strokeStyle = '#262626'; g.fillStyle = '#A1A1A1'; g.lineWidth = 1; g.textAlign = 'right';
    for (var d = mn; d <= mx; d += 10) {
      g.beginPath(); g.moveTo(x0, Y(d) + 0.5); g.lineTo(x1, Y(d) + 0.5); g.stroke();
      g.fillText(d + ' dB', x0 - 8, Y(d));
    }
    // Marks: the allowed Wi-Fi channels and the BLE advertising channels
    var wfTop = top + plotH + gap, rowH = Math.max(2, Math.min(10, Math.floor((H - wfTop - 4) / Math.max(rows.length, 1))));
    g.textAlign = 'center';
    V.allowed.wifi_marks.forEach(function (m) {
      if (m.mhz < lo || m.mhz > hi) return;
      g.strokeStyle = '#5C5C5C'; g.setLineDash([]);
      g.beginPath(); g.moveTo(X(m.mhz) + 0.5, top); g.lineTo(X(m.mhz) + 0.5, top + plotH); g.stroke();
      g.fillStyle = '#EDEDED'; label('ch ' + m.channel, X(m.mhz), 9);
    });
    V.allowed.ble_channels.forEach(function (m) {
      if (m.mhz < lo || m.mhz > hi) return;
      g.strokeStyle = '#5C5C5C'; g.setLineDash([3, 3]);
      g.beginPath(); g.moveTo(X(m.mhz) + 0.5, top); g.lineTo(X(m.mhz) + 0.5, top + plotH); g.stroke();
      g.setLineDash([]);
      g.fillStyle = '#A1A1A1'; label('BLE ' + m.channel, X(m.mhz), 9);
    });
    // Horizontal scale
    var step = fw > 400 ? 100 : fw > 150 ? 50 : fw > 60 ? 10 : 5;
    g.fillStyle = '#A1A1A1';
    for (var m = Math.ceil(lo / step) * step; m <= hi; m += step) label(String(m), X(m), top + plotH + 14);
    g.textAlign = 'right'; g.fillText('MHz', x1, top + plotH + 28);
    // The latest sweep
    var last = rows[rows.length - 1].db;
    g.strokeStyle = '#4C8DFF'; g.lineWidth = 2; g.lineJoin = 'round';
    g.beginPath();
    last.forEach(function (v, i) { var px = X(f[i]), py = Y(v); if (i) g.lineTo(px, py); else g.moveTo(px, py); });
    g.stroke();
    // History (newest row on top)
    var bw = (x1 - x0) / f.length;
    for (var r = 0; r < rows.length; r++) {
      var row = rows[rows.length - 1 - r].db, y = wfTop + r * rowH;
      if (y + rowH > H) break;
      for (var i = 0; i < row.length; i++) {
        g.fillStyle = ramp((row[i] - mn) / (mx - mn));
        g.fillRect(x0 + i * bw, y, Math.ceil(bw), rowH);
      }
    }
    g.fillStyle = '#A1A1A1'; g.textAlign = 'right';
    g.fillText('now', x0 - 8, wfTop + 6);
    var span = (rows[rows.length - 1].t_ms - rows[0].t_ms) / 1000;
    if (rows.length > 4) g.fillText('-' + Math.round(span) + ' s', x0 - 8, Math.min(H - 8, wfTop + (rows.length - 1) * rowH));

    var peak = 0;
    last.forEach(function (v, i) { if (v > last[peak]) peak = i; });
    $('specMeta').textContent = f[0].toFixed(1) + '–' + f[f.length - 1].toFixed(1) + ' MHz · peak ' + f[peak].toFixed(1) + ' MHz (' + last[peak].toFixed(1) + ' dB, relative)';
  }

  window.addEventListener('resize', function () { if (V) drawSpectrum(); });
  load();
  setInterval(function () { if (!document.hidden && !busy) load(); }, 1500);
})();
