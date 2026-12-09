// Yatimata モニター。
// 核が受信してまとめた一覧(/api/monitor)を読んで描く。この画面から核へ頼めるのは
// 「受信を始める」「止める」の 2 つだけで、どちらも受信専用。周波数やチャンネルは画面から指定できず、
// 許可範囲に書いてあるものだけを核が回る。
(function () {
  'use strict';
  var TOKEN = document.querySelector('meta[name="yatimata-token"]').content;
  var $ = function (id) { return document.getElementById(id); };
  var V = null;        // 最後に読めた状態
  var busy = false;    // 始める・止めるの返事を待っている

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
    if (ms < 1500) return 'いま';
    if (ms < 60000) return Math.round(ms / 1000) + ' 秒前';
    return Math.round(ms / 60000) + ' 分前';
  }

  function load() {
    return fetch('api/monitor', { cache: 'no-store' }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); }).then(function (x) {
      if (!x.ok) { V = null; down(x.j.error || '核に届きません'); return; }
      if (x.j.none) { V = null; none(); return; }
      V = x.j;
      render();
    }).catch(function () { V = null; down('画面のサーバに届きません'); });
  }

  function down(msg) {
    $('state').textContent = '起動していない';
    $('state').className = 'tag off';
    $('toggle').disabled = true;
    $('notice').textContent = msg + '。核を起動してから開き直してください。';
  }

  // 機材を登録した核が動いていないとき。
  function none() {
    $('proj').textContent = '';
    $('state').textContent = '機材なし';
    $('state').className = 'tag off';
    $('toggle').disabled = true;
    $('notice').textContent = 'Wi-Fi アダプタか HackRF One を登録した核が動いていません。「はじめに」で機材を登録し、核を起動してから開き直してください。';
    $('sources').textContent = '';
  }

  function act(path) {
    busy = true;
    $('toggle').disabled = true;
    fetch(path, { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'X-Yatimata-Token': TOKEN }, body: '{}' })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (x) { busy = false; if (!x.ok) $('notice').textContent = x.j.error || '頼めませんでした'; return load(); })
      .catch(function () { busy = false; $('notice').textContent = '画面のサーバに届きません'; });
  }
  $('toggle').addEventListener('click', function () {
    if (!V || busy) return;
    act(V.running ? 'api/monitor/stop' : 'api/monitor/start');
  });

  var SRC = [['sdr', 'スペクトラム(HackRF One)'], ['wifi', 'Wi-Fi(アダプタ)'], ['ble', 'BLE の広告(HackRF One)']];
  var ST = { ok: '受信中', paused: '休んでいる', error: '受信できていない', off: '使わない' };

  function render() {
    var a = V.allowed;
    // 機材は 1 つの核に登録されている。受けてよい範囲は、その核の許可範囲で決まる。
    $('proj').textContent = '機材の登録先: ' + (V.owner.name || V.owner.id);
    var st = $('state');
    st.textContent = V.running ? '受信中' : '止まっている';
    st.className = 'tag ' + (V.running ? 'live' : 'off');
    var t = $('toggle');
    t.textContent = V.running ? '受信を止める' : '受信を始める';
    var usable = a.devices.wifi || a.devices.sdr;
    t.disabled = busy || (!V.running && !usable);

    var parts = [];
    if (!usable) parts.push('このプロジェクトには Wi-Fi アダプタも HackRF One も登録されていません。');
    else {
      if (a.sdr_rx_mhz.length) parts.push('周波数 ' + a.sdr_rx_mhz.map(function (r) { return r[0] + '–' + r[1] + ' MHz'; }).join('、'));
      if (a.channels.length) parts.push('Wi-Fi ch ' + a.channels.join(' / ') + (a.wifi_survey ? '(周辺の AP も一覧に出す)' : '(許可範囲の BSSID だけ)'));
      parts.push(a.ble_adv ? 'BLE の広告 ch ' + (a.ble_channels.map(function (c) { return c.channel; }).join(' / ') || '—') : 'BLE の広告は許可範囲で許していない');
    }
    $('notice').textContent = (usable ? '許可範囲どおりに受ける: ' : '') + parts.join(' ・ ') + (V.active_run && V.running ? ' ・ 実行 ' + V.active_run + ' が動いているあいだは休みます。' : '');

    var box = $('sources');
    box.textContent = '';
    SRC.forEach(function (s) {
      var x = V.sources[s[0]];
      var state = V.running ? x.state : 'off';
      var label = V.running ? (ST[state] || state) : '止まっている';
      var why = V.running ? x.detail : '';
      if (V.running && state === 'ok' && x.ago_ms != null) why = (why ? why + ' ・ ' : '') + '最後に受けたのは ' + ago(x.ago_ms);
      box.appendChild(el('div', { cls: 'src ' + (state === 'ok' ? 'ok' : '') }, [el('b', { text: s[1] }), el('span', { cls: 'st', text: label }), el('span', { cls: 'why', text: why })]));
    });

    drawSpectrum();
    tableAps();
    tableBle();
  }

  // ---- 一覧 ----
  function meter(frac) {
    var i = el('i');
    i.style.width = Math.round(Math.max(0, Math.min(1, frac)) * 100) + '%';
    return el('span', { cls: 'meter' }, [i]);
  }
  function head(cols) {
    return el('tr', {}, cols.map(function (c) { return el('th', { cls: c[1] || '', scope: 'col', text: c[0] }); }));
  }
  var SEC = { rsn: 'WPA2/3', wpa: 'WPA', privacy_bit_only: 'WEP', open: '暗号なし' };

  function tableAps() {
    var tb = $('aps');
    tb.textContent = '';
    var a = V.allowed;
    $('apMeta').textContent = V.running ? V.aps.length + ' 台' + (a.wifi_survey ? '' : '(許可範囲の BSSID だけ)') : '';
    if (!V.aps.length) {
      var why = !V.running ? '受信を始めると、ここに出ます。'
        : V.sources.wifi.state === 'off' ? V.sources.wifi.detail
        : a.wifi_survey ? 'まだビーコンを受けていません。' : '許可範囲の BSSID のビーコンを、まだ受けていません。';
      tb.appendChild(el('tr', {}, [el('td', { cls: 'empty', text: why })]));
      return;
    }
    tb.appendChild(head([['名前(SSID)'], ['ch', 'num'], ['強さ', 'num'], ['暗号'], ['ビーコン', 'num'], ['最後']]));
    V.aps.forEach(function (p) {
      var name = el('td', { cls: 'name' }, [p.target ? el('span', { cls: 'tag live', text: '検査対象' }) : null, p.target ? ' ' : null, p.ssid || '(名前なし)', el('br'), el('span', { cls: 'id', text: p.bssid })]);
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
    $('bleMeta').textContent = V.running && V.sources.ble.state !== 'off' ? V.ble.length + ' 台 ・ 読めた広告 ' + V.ble_packets + ' 個' : '';
    if (!V.ble.length) {
      var why = !V.running ? '受信を始めると、ここに出ます。' : V.sources.ble.state === 'off' ? V.sources.ble.detail : 'まだ広告を読めていません。';
      tb.appendChild(el('tr', {}, [el('td', { cls: 'empty', text: why })]));
      return;
    }
    tb.appendChild(head([['名前とアドレス'], ['種類'], ['ch', 'num'], ['強さ', 'num'], ['広告', 'num'], ['最後']]));
    V.ble.forEach(function (d) {
      tb.appendChild(el('tr', { cls: d.ago_ms > 30000 ? 'old' : '' }, [
        el('td', { cls: 'name' }, [d.name || '(名前なし)', el('br'), el('span', { cls: 'id', text: d.addr + (d.random ? ' ランダム' : ' 公開') })]),
        el('td', { cls: 'id', text: d.pdu.replace(/^ADV_/, '').replace(/_IND$/, '') }), el('td', { cls: 'num', text: String(d.channel) }),
        el('td', { cls: 'num' }, [meter((d.power_dbfs + 45) / 40), d.power_dbfs.toFixed(1) + ' dB']),
        el('td', { cls: 'num', text: String(d.packets) }), el('td', { text: ago(d.ago_ms) })
      ]));
    });
  }

  // ---- スペクトラム ----
  // 上: いちばん新しい掃引の線。下: 時間変化(新しい行が上)。色は 黒 → 青 → 白 の一方向の濃淡。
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
      g.fillText(!V.running ? '受信を始めると、ここに出ます。' : s.state === 'off' ? s.detail : s.state === 'paused' ? s.detail : 'まだ掃引を受けていません。', W / 2, H / 2);
      $('specMeta').textContent = '';
      $('specLegend').textContent = '';
      return;
    }
    var L = 68, R = 12, plotH = 150, gap = 34, top = 22;
    var x0 = L, x1 = W - R, fw = f[f.length - 1] - f[0] || 1;
    var bin = f.length > 1 ? f[1] - f[0] : 1;
    var lo = f[0] - bin / 2, hi = f[f.length - 1] + bin / 2;
    var X = function (mhz) { return x0 + (mhz - lo) / (hi - lo) * (x1 - x0); };
    // 目盛りの範囲は、いま持っている全部の行から決める。
    // 下は、たまに出る極端に低い値に引っぱられないよう、下から 2% の所を使う。
    var all = [];
    rows.forEach(function (r) { r.db.forEach(function (v) { all.push(v); }); });
    all.sort(function (p, q) { return p - q; });
    var mn = Math.floor(all[Math.floor(all.length * 0.02)] / 10) * 10, mx = Math.ceil(all[all.length - 1] / 10) * 10;
    if (mx - mn < 20) mx = mn + 20;
    var Y = function (db) { return top + (1 - (Math.max(mn, db) - mn) / (mx - mn)) * plotH; };
    // 端の印の文字が切れないように、枠の中へ寄せる。
    var label = function (text, x, y) { var w = g.measureText(text).width / 2; g.fillText(text, Math.max(x0 + w, Math.min(x1 - w, x)), y); };

    // 縦の目盛り
    g.strokeStyle = '#262626'; g.fillStyle = '#A1A1A1'; g.lineWidth = 1; g.textAlign = 'right';
    for (var d = mn; d <= mx; d += 10) {
      g.beginPath(); g.moveTo(x0, Y(d) + 0.5); g.lineTo(x1, Y(d) + 0.5); g.stroke();
      g.fillText(d + ' dB', x0 - 8, Y(d));
    }
    // 印: 許可した Wi-Fi のチャンネルと、BLE の広告チャンネル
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
    // 横の目盛り
    var step = fw > 400 ? 100 : fw > 150 ? 50 : fw > 60 ? 10 : 5;
    g.fillStyle = '#A1A1A1';
    for (var m = Math.ceil(lo / step) * step; m <= hi; m += step) label(String(m), X(m), top + plotH + 14);
    g.textAlign = 'right'; g.fillText('MHz', x1, top + plotH + 28);
    // 最新の線
    var last = rows[rows.length - 1].db;
    g.strokeStyle = '#4C8DFF'; g.lineWidth = 2; g.lineJoin = 'round';
    g.beginPath();
    last.forEach(function (v, i) { var px = X(f[i]), py = Y(v); if (i) g.lineTo(px, py); else g.moveTo(px, py); });
    g.stroke();
    // 時間変化(新しい行が上)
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
    g.fillText('いま', x0 - 8, wfTop + 6);
    var span = (rows[rows.length - 1].t_ms - rows[0].t_ms) / 1000;
    if (rows.length > 4) g.fillText(Math.round(span) + ' 秒前', x0 - 8, Math.min(H - 8, wfTop + (rows.length - 1) * rowH));

    var peak = 0;
    last.forEach(function (v, i) { if (v > last[peak]) peak = i; });
    $('specMeta').textContent = f[0].toFixed(1) + '–' + f[f.length - 1].toFixed(1) + ' MHz ・ ' + f.length + ' 点 ・ いちばん強い所 ' + f[peak].toFixed(1) + ' MHz(' + last[peak].toFixed(1) + ' dB)';
    $('specLegend').textContent = '上の線はいちばん新しい掃引、下の帯は時間変化(上が新しい。暗いほど弱く、白いほど強い: ' + mn + '〜' + mx + ' dB)。dB は HackRF の相対値で、絶対的な電力(dBm)ではありません。実線の印は許可した Wi-Fi のチャンネル、点線は BLE の広告チャンネル。';
  }

  window.addEventListener('resize', function () { if (V) drawSpectrum(); });
  load();
  setInterval(function () { if (!document.hidden && !busy) load(); }, 1500);
})();
