// Yatimata Console の動き。
// 画面の状態は state の 3 つだけ: focus(口や種類での絞り込み)、win(時間帯)、finding(開いている発見)。
// 発見の一覧、図の部品、時系列のバー、アシスタントは、どれもこの 3 つを書き換えるだけで画面を動かす。
// 記録は /api/view から読む。画面から出せる書き込みは「すべて停止」と、アシスタントへの質問だけ。
(function () {
  'use strict';
  var TOKEN = document.querySelector('meta[name="yatimata-token"]').content;
  var V = null;          // 記録から組み立てた表示用のデータ(/api/view)
  var seenAt = 0;        // V を受け取った時刻(performance.now)
  var down = false;      // 核に届かない
  // 開いているプロジェクト。お試し(demo/)のときは、案内の文言を変える。
  var meta = function (n) { var m = document.querySelector('meta[name="' + n + '"]'); return m ? m.content : ''; };
  var DEMO = meta('yatimata-demo') === '1';
  var PROJECT = meta('yatimata-project');
  var DOWN_MSG = DEMO ? 'お試しは起動していません。この機械の端末で demo/up.sh を打つと始まります。' : '核に届きません。表示は最後に読めた記録です。';
  var state = { focus: null, win: null, finding: null, msgs: [] };
  var T = { unit: 1, cols: 60, per: 1 };   // 時系列の刻み
  // ?run=<実行の番号> で過去の実行を開ける。指定がなければ、動いている実行か最後の実行。
  var RUN = (function () { var m = /[?&]run=([A-Za-z0-9._-]+)/.exec(location.search); return m ? '?run=' + m[1] : ''; })();

  var RGB = { pass: '76,141,255', stop: '232,71,46', manual: '237,237,237', fail: '92,92,92' };
  var NAMES = { stop: '止めた', manual: '手作業', fail: '失敗' };
  var STATUS = { running: '実行中', stopped: '停止', done: '完了', completed: '完了', failed: '失敗' };
  var SVG = 'http://www.w3.org/2000/svg';
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function pad(n) { return n < 10 ? '0' + n : String(n); }

  // ---- 記録の見方 ----
  function events() { return V ? V.events : []; }
  function minuteOf(e) { return Math.floor(e.t / 60000); }
  function reached(e) { return e.r === 'pass' || e.r === 'manual'; }
  function match(e, focus, win) {
    if (focus) {
      if (focus === 'stop' || focus === 'fail' || focus === 'manual') { if (e.r !== focus) return false; }
      else if (focus.indexOf('dev:') === 0) { if (!reached(e) || e.s !== focus.slice(4)) return false; }
      else if (focus.indexOf('asset:') === 0) { if (!reached(e) || e.a !== focus.slice(6)) return false; }
    }
    if (win) { var m = minuteOf(e); if (m < win.a || m > win.b) return false; }
    return true;
  }
  function tally(focus, win) {
    var c = { pass: 0, stop: 0, fail: 0, manual: 0, dev: {}, asset: {}, pair: {} };
    events().forEach(function (e) {
      if (!match(e, focus, win)) return;
      c[e.r] += 1;
      if (!reached(e)) return;
      if (e.s) c.dev[e.s] = (c.dev[e.s] || 0) + 1;
      if (e.a) c.asset[e.a] = (c.asset[e.a] || 0) + 1;
      if (e.s && e.a) c.pair[e.s + '>' + e.a] = (c.pair[e.s + '>' + e.a] || 0) + 1;
    });
    return c;
  }
  function clockAt(minute) {
    if (!V || !V.run) return '';
    var d = new Date(V.run.startedMs + minute * 60000);
    return d.getHours() + ':' + pad(d.getMinutes());
  }
  function winLabel(w) { return clockAt(w.a) + '–' + clockAt(w.b + 1); }
  function span(ms) {
    var s = Math.max(0, Math.floor(ms / 1000)), h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60);
    return (h ? h + ':' + pad(m) : String(m)) + ':' + pad(s % 60);
  }
  function ifaceById(id) { return V ? V.host.interfaces.filter(function (i) { return i.id === id; })[0] : null; }
  function targetById(id) { return V ? V.targets.filter(function (t) { return t.id === id; })[0] : null; }
  function findingById(id) { return V ? V.findings.filter(function (f) { return f.id === id; })[0] : null; }
  function focusName(focus) {
    if (!focus) return '全体';
    if (NAMES[focus]) return NAMES[focus];
    var x = focus.indexOf('dev:') === 0 ? ifaceById(focus.slice(4)) : targetById(focus.slice(6));
    return x ? x.name : focus;
  }
  function set(patch) { Object.keys(patch).forEach(function (k) { state[k] = patch[k]; }); render(); }
  function toggleFocus(f) { set({ focus: state.focus === f ? null : f, finding: null }); }

  // ---- 記録が変わるたびに組み直すもの ----
  function build() {
    var run = V.run;
    $('runId').textContent = run ? run.id : '実行なし';
    $('runId').title = run ? run.goal : '';
    $('ceiling').textContent = V.ceiling.label;
    $('hostName').textContent = V.host.name;
    var jc = V.jobCounts || {}, total = 0;
    Object.keys(jc).forEach(function (k) { total += jc[k]; });
    $('jobLine').textContent = total ? '　仕事 ' + ((jc.done || 0) + (jc.exhausted || 0)) + ' / ' + total : '';

    // 左: 口
    var ifs = $('ifs');
    ifs.textContent = '';
    ifs.className = 'abs' + (V.host.interfaces.length <= 3 ? ' few' : '');
    V.host.interfaces.forEach(function (it) {
      var b = el('button', 'card iface dim' + (it.state && it.state !== 'ok' ? ' bad' : ''));
      b.type = 'button';
      b.dataset.dev = it.id;
      var name = el('b');
      name.appendChild(el('span', 'n'));
      name.appendChild(document.createTextNode(it.name));
      b.appendChild(name);
      b.appendChild(el('span', 'mono', it.detail + (it.state && it.state !== 'ok' ? '　' + it.state : '')));
      b.addEventListener('click', function () { toggleFocus('dev:' + it.id); });
      ifs.appendChild(b);
    });

    // 中央: 検査対象
    var box = $('targets');
    box.textContent = '';
    var roomy = !V.subject && V.targets.filter(function (t) { return t.role !== 'band'; }).length <= 2 && V.targets.length <= 3;
    // 対象がどれも 1 台の機器の面であるとき、その機器の名前を列の見出しに 1 回だけ出す。
    if (V.subject) {
      var hd = el('div', 'subject');
      hd.appendChild(el('span', 'label', V.subject.label));
      hd.appendChild(el('span', 'name', V.subject.name));
      box.appendChild(hd);
    }
    // 枠が多いときは詰めて、上の帯や下の時間軸にはみ出さないようにする。
    var dense = V.targets.length > 4;
    box.classList.toggle('dense', dense);
    V.targets.forEach(function (t) {
      // 受信してよい帯域は検査対象ではないので、別の見た目にする。
      var later = t.role === 'later';
      var b = el('button', 'card target dim' + (t.role === 'band' ? ' band' : later ? ' later' : roomy ? ' main' : ''));
      b.type = 'button';
      if (later) { b.disabled = true; } else { b.dataset.asset = t.id; }
      b.appendChild(el('span', 'label', t.label));
      b.appendChild(el('span', 'name', t.name));
      var facts = el('span', 'facts');
      t.facts.slice(0, roomy ? 5 : dense ? 1 : 2).forEach(function (f) { facts.appendChild(el('span', null, f)); });
      b.appendChild(facts);
      if (!later) b.addEventListener('click', function () { toggleFocus('asset:' + t.id); });
      box.appendChild(b);
    });

    // 右: 発見
    var list = $('findings');
    var top = list.scrollTop;
    list.textContent = '';
    $('nFindings').textContent = V.findings.length;
    if (!V.findings.length) list.appendChild(el('div', 'empty', run ? 'まだありません' : '実行がありません'));
    V.findings.forEach(function (f) {
      var b = el('button', 'finding');
      b.type = 'button';
      b.dataset.id = f.id;
      b.dataset.state = f.state;
      var sev = el('span', 'sev', f.badge);
      sev.dataset.state = f.state;
      var body = el('span');
      body.appendChild(el('span', 'title', f.title));
      var t = targetById(f.asset);
      body.appendChild(el('span', 'where', (t ? t.name : f.asset) + '　' + clockAt(Math.floor(f.t / 60000))));
      b.appendChild(sev);
      b.appendChild(body);
      b.addEventListener('click', function () {
        if (state.finding === f.id) set({ finding: null, focus: null, win: null });
        else set({ finding: f.id, focus: 'asset:' + f.asset, win: null });
      });
      var ev = el('div', 'evidence');
      ev.dataset.for = f.id;
      f.evidence.forEach(function (line) { ev.appendChild(el('span', null, line)); });
      list.appendChild(b);
      list.appendChild(ev);
    });
    list.scrollTop = top;

    // 下: 時系列の枠。幅は時間の上限ぶん。列が 120 を超えないように刻みを決める。
    var budgetMin = Math.max(1, Math.ceil((run ? run.budgetMs : 3600000) / 60000));
    var unit = Math.max(1, Math.ceil(budgetMin / 120));
    var n = Math.ceil(budgetMin / unit);
    if (T.unit !== unit || T.cols !== n || !$('cols').children.length) {
      T.unit = unit; T.cols = n;
      var cols = $('cols'), segs = $('segs');
      cols.textContent = ''; segs.textContent = '';
      cols.className = 'abs' + (n > 72 ? ' dense' : '');
      for (var i = 0; i < n; i += 1) cols.appendChild(el('div'));
      for (var s = 0; s < n; s += 5) {
        (function (a, b) {
          var btn = el('button');
          btn.type = 'button';
          btn.style.flex = (Math.min(n, s + 5) - s) + ' 1 0';
          btn.dataset.a = a; btn.dataset.b = b;
          btn.addEventListener('click', function () {
            var same = state.win && state.win.a === a && state.win.b === b;
            set({ win: same ? null : { a: a, b: b } });
          });
          segs.appendChild(btn);
        })(s * unit, Math.min(n, s + 5) * unit - 1);
      }
    }
    Array.prototype.forEach.call($('segs').children, function (btn) {
      btn.setAttribute('aria-label', clockAt(Number(btn.dataset.a)) + ' から ' + (Number(btn.dataset.b) - Number(btn.dataset.a) + 1) + ' 分');
    });
    $('axisStart').textContent = run ? clockAt(0) : '';
    $('axisEnd').textContent = run ? clockAt(budgetMin) : '';

    // 記録から消えたものを指していたら、絞り込みを外す。
    if (state.finding && !findingById(state.finding)) state.finding = null;
    if (state.focus && !NAMES[state.focus] && focusName(state.focus) === state.focus) state.focus = null;
  }

  // 舞台の中での位置。舞台は transform で縮むので、offset をたどって求める。
  function place(node) {
    var x = 0, y = 0, n = node;
    while (n && n.id !== 'stage') { x += n.offsetLeft; y += n.offsetTop; n = n.offsetParent; }
    return { x: x, y: y, w: node.offsetWidth, h: node.offsetHeight };
  }

  // 検査対象から口へ向かう線。対象へ入力した口だけ、対象側にも矢じりを付ける。
  function drawWires(c, has) {
    var svg = $('wires'), ports = $('ports');
    svg.textContent = ''; ports.textContent = '';
    if (!V) return;
    var o = { x: 280, y: 136 };   // style.css の #wires の位置
    var perDev = {}, perAsset = {};
    V.links.forEach(function (l) { perDev[l.dev] = (perDev[l.dev] || 0) + 1; perAsset[l.asset] = (perAsset[l.asset] || 0) + 1; });
    var seenDev = {}, seenAsset = {};
    V.links.forEach(function (l, i) {
      var a = document.querySelector('.iface[data-dev="' + CSS.escape(l.dev) + '"]');
      var b = document.querySelector('.target[data-asset="' + CSS.escape(l.asset) + '"]');
      if (!a || !b) return;
      var pa = place(a), pb = place(b);
      var ka = seenDev[l.dev] = (seenDev[l.dev] || 0) + 1, kb = seenAsset[l.asset] = (seenAsset[l.asset] || 0) + 1;
      var y1 = pa.y + pa.h * ka / (perDev[l.dev] + 1) - o.y;
      var y2 = pb.y + pb.h * kb / (perAsset[l.asset] + 1) - o.y;
      var x1 = pa.x + pa.w - o.x + 9, x2 = pb.x - o.x - 32;
      var mid = Math.min(x2 - 12, x1 + 44 + (i % 4) * 14);
      var n = c.pair[l.dev + '>' + l.asset] || 0;
      var g = document.createElementNS(SVG, 'g');
      g.setAttribute('class', (has && !n ? 'off' : '') + (!has && !n ? ' idle' : ''));
      var p = document.createElementNS(SVG, 'path');
      p.setAttribute('class', 'wire');
      p.setAttribute('d', 'M' + x2 + ' ' + y2 + ' H' + mid + ' V' + y1 + ' H' + x1);
      g.appendChild(p);
      var head = document.createElementNS(SVG, 'path');
      head.setAttribute('class', 'head');
      head.setAttribute('d', 'M' + (x1 - 9) + ' ' + y1 + ' l9 -5 v10 z');
      g.appendChild(head);
      var t = document.createElementNS(SVG, 'text');
      t.setAttribute('x', x1 + 22);
      t.setAttribute('y', y1 - 10);
      t.textContent = n;
      g.appendChild(t);
      svg.appendChild(g);
      var port = el('div', 'port dim' + (has && !n ? ' off' : '') + (!has && !n ? ' idle' : ''), l.tag + (l.both ? ' ⇄' : ''));
      port.style.left = (pb.x - 32) + 'px';
      port.style.top = (y2 + o.y - 16) + 'px';
      if (l.both) port.title = '対象への入力あり';
      ports.appendChild(port);
    });
  }

  // ---- 状態か記録が変わるたびに描き直すもの ----
  function render() {
    if (!V) return;
    var c = tally(state.focus, state.win);
    var has = !!(state.focus || state.win);
    // この機械の口から出ていった依頼の数(手作業を含む)。
    var out = 0;
    Object.keys(c.dev).forEach(function (k) { out += c.dev[k]; });
    $('nPass').textContent = out;

    Array.prototype.forEach.call(document.querySelectorAll('.iface'), function (b) {
      var n = c.dev[b.dataset.dev] || 0;
      b.querySelector('.n').textContent = n;
      b.classList.toggle('off', has && !n);
      b.setAttribute('aria-pressed', String(state.focus === 'dev:' + b.dataset.dev));
    });
    Array.prototype.forEach.call(document.querySelectorAll('.target'), function (b) {
      b.classList.toggle('off', has && !(c.asset[b.dataset.asset] || 0));
      b.setAttribute('aria-pressed', String(state.focus === 'asset:' + b.dataset.asset));
    });
    drawWires(c, has);

    // 時系列。1 列が T.unit 分。多い列があるときは、四角 1 つが複数件を表す。
    var buckets = [], max = 0, i;
    for (i = 0; i < T.cols; i += 1) buckets.push({});
    events().forEach(function (e) {
      var k = Math.floor(minuteOf(e) / T.unit);
      if (k < 0 || k >= T.cols) return;
      var key = e.r + (match(e, state.focus, state.win) ? '1' : '0');
      buckets[k][key] = (buckets[k][key] || 0) + 1;
      buckets[k].n = (buckets[k].n || 0) + 1;
      if (buckets[k].n > max) max = buckets[k].n;
    });
    var per = Math.max(1, Math.ceil(max / 7));
    var elapsedCol = V.run ? Math.floor(V.run.elapsedMs / 60000 / T.unit) : -1;
    Array.prototype.forEach.call($('cols').children, function (col, k) {
      var parts = [], y = 0;
      ['pass', 'manual', 'fail', 'stop'].forEach(function (r) {
        [['1', 1], ['0', 0.25]].forEach(function (m) {
          var n = buckets[k][r + m[0]] || 0;
          for (var q = Math.ceil(n / per); q > 0 && y < 70; q -= 1) {
            parts.push('rgba(' + RGB[r] + ',' + m[1] + ') ' + y + 'px ' + (y + 8) + 'px');
            parts.push('transparent ' + (y + 8) + 'px ' + (y + 10) + 'px');
            y += 10;
          }
        });
      });
      col.style.background = parts.length ? 'linear-gradient(to top, ' + parts.join(', ') + ', transparent ' + y + 'px)' : 'transparent';
      col.className = k <= elapsedCol ? 'elapsed' : '';
    });
    $('axisScale').textContent = per > 1 || T.unit > 1 ? '■ ' + per + ' 件　1 列 ' + T.unit + ' 分' : '';
    Array.prototype.forEach.call($('segs').children, function (b) {
      var on = !!state.win && state.win.a === Number(b.dataset.a) && state.win.b === Number(b.dataset.b);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });

    Array.prototype.forEach.call(document.querySelectorAll('.finding'), function (b) {
      b.setAttribute('aria-expanded', String(state.finding === b.dataset.id));
    });
    Array.prototype.forEach.call(document.querySelectorAll('.evidence'), function (ev) {
      ev.classList.toggle('open', state.finding === ev.dataset.for);
    });

    var labels = [];
    var f = state.finding && findingById(state.finding);
    if (f) labels.push(f.badge + '　' + focusName(state.focus));
    else if (state.focus) labels.push(focusName(state.focus));
    if (state.win) labels.push(winLabel(state.win));
    $('filter').className = 'abs' + (has ? ' on' : '');
    $('filterLabel').textContent = labels.join('　');
    $('filterCounts').textContent = '実行 ' + c.pass + '　止めた ' + c.stop + '　失敗 ' + c.fail + '　手作業 ' + c.manual;

    var box = $('msgs');
    box.textContent = '';
    state.msgs.slice().reverse().forEach(function (m) {
      var node = el('div', 'msg ' + m.who + (m.wait ? ' wait' : ''));
      if (m.who === 'me') { node.textContent = m.text; }
      else {
        node.appendChild(el('div', null, m.text));
        if (m.act) node.appendChild(el('div', 'act', '画面: ' + m.act));
      }
      box.appendChild(node);
    });
    head();
  }

  // 上の帯。時計は 1 秒ごとに進める。
  function head() {
    var run = V && V.run;
    var live = !!(run && run.running) && !down;
    var st = $('runStatus');
    st.textContent = down ? '核に届かない' : run ? (run.stopReason === 'goal_reached' ? '目標達成' : STATUS[run.status] || run.status) : '';
    st.className = 'tag' + (live ? ' live' : '');
    st.title = run && run.stopReason ? String(run.stopReason) : '';
    // まだ実行がないか、核に届かないときは、はじめの設定への入口を出す。
    $('setupLink').hidden = DEMO || (!!run && !down);
    $('projTag').textContent = PROJECT;
    $('projTag').hidden = !PROJECT;
    if (run) {
      var ms = run.elapsedMs + (live ? performance.now() - seenAt : 0);
      $('clock').textContent = span(Math.min(ms, live ? Infinity : ms)) + ' / ' + span(run.budgetMs);
    } else $('clock').textContent = '';
    var btn = $('stopAll');
    if (!btn.dataset.busy) {
      btn.disabled = !live;
      btn.textContent = run && !run.running ? '停止済み' : 'すべて停止';
    }
  }

  function fit() {
    var narrow = window.innerWidth < 1440;
    document.body.classList.toggle('narrow', narrow);
    var w = narrow ? 1320 : 1680;
    var k = Math.min(window.innerWidth / w, window.innerHeight / 896);
    $('stage').style.transform = 'translate(' + Math.max(0, (window.innerWidth - w * k) / 2) + 'px, 0) scale(' + k + ')';
  }

  // ---- 記録の取り込み ----
  var loading = false, again = false;
  function load() {
    if (loading) { again = true; return; }
    loading = true;
    fetch('api/view' + RUN, { cache: 'no-store' }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); }).then(function (x) {
      if (!x.ok) throw new Error(x.j.error || 'error');
      down = false;
      V = x.j;
      seenAt = performance.now();
      $('notice').textContent = '';
      build();
      render();
    }).catch(function (e) {
      down = true;
      $('notice').textContent = DOWN_MSG;
      head();
    }).then(function () {
      loading = false;
      if (again) { again = false; load(); }
    });
  }
  function listen() {
    var es = new EventSource('api/stream');
    es.onmessage = function (m) {
      var d = {};
      try { d = JSON.parse(m.data); } catch (e) { return; }
      if (d.down) { down = true; $('notice').textContent = DOWN_MSG; head(); }
      else load();
    };
    es.onerror = function () { down = true; head(); };
  }

  function post(path, body) {
    return fetch(path, { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'X-Yatimata-Token': TOKEN }, body: JSON.stringify(body || {}) })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || 'error'); return j; }); });
  }

  // すべて停止。CLI の `run stop` と同じ経路を呼ぶ。確認は挟まない。
  function stopAll() {
    var btn = $('stopAll');
    btn.dataset.busy = '1';
    btn.disabled = true;
    btn.textContent = '停止中';
    post('api/stop').then(function () { $('notice').textContent = '停止を依頼しました。'; }, function (e) { $('notice').textContent = '停止できませんでした: ' + e.message; })
      .then(function () { delete btn.dataset.busy; load(); });
  }

  // ---- アシスタント ----
  // モデルが使えるときは /api/ask が答える。モデルに渡る道具は「記録を読む」「画面の状態を書き換える」の 2 種類だけ。
  // 使えないとき(割り当てなし、利用枠切れ、拒否)は、下の決まった応答で答える。
  function countFindings(asset) { return V.findings.filter(function (f) { return f.asset === asset; }).length; }
  function answer(q) {
    if (!V) return { keep: true, text: 'まだ記録を読めていません。' };
    var tm = q.match(/(\d{1,2})[::](\d{2})/);
    if (/戻|リセット|全体|解除/.test(q)) return { focus: null, win: null, text: '全体に戻しました。', act: '全体' };
    if (tm && V.run) {
      var d = new Date(V.run.startedMs);
      d.setHours(parseInt(tm[1], 10), parseInt(tm[2], 10), 0, 0);
      var idx = Math.round((d.getTime() - V.run.startedMs) / 60000);
      var last = T.cols * T.unit - 1;
      idx = Math.max(2, Math.min(last - 2, idx));
      var w = { a: idx - 2, b: idx + 2 };
      var t = tally(null, w);
      return { focus: null, win: w, text: '実行 ' + t.pass + '、止めた ' + t.stop + '、失敗 ' + t.fail + '、手作業 ' + t.manual + '。', act: winLabel(w) };
    }
    if (/確定|重|深刻|危/.test(q)) {
      var top = V.findings.filter(function (f) { return f.state === 'verified'; })[0];
      if (!top) return { keep: true, text: '確定した発見はまだありません。' };
      return { finding: top.id, focus: 'asset:' + top.asset, win: null, text: top.title + '。' + (top.evidence[0] || ''), act: top.badge + '　' + focusName('asset:' + top.asset) };
    }
    if (/発見|見つ|候補/.test(q)) {
      var n = {}, parts = [];
      V.findings.forEach(function (f) { n[f.badge] = (n[f.badge] || 0) + 1; });
      Object.keys(n).forEach(function (k) { parts.push(k + ' ' + n[k]); });
      return { keep: true, text: '発見 ' + V.findings.length + (parts.length ? '。' + parts.join('、') : '') + '。' };
    }
    if (/止/.test(q)) {
      var why = {}, best = '';
      events().forEach(function (e) { if (e.r === 'stop') { why[e.w] = (why[e.w] || 0) + 1; if (!best || why[e.w] > why[best]) best = e.w; } });
      var ns = tally('stop', null).stop;
      return { focus: 'stop', win: null, text: '止めた ' + ns + '。' + (ns ? '核が実行前に断ったもので、機器には届いていません。' + (best ? '最多の理由は ' + best + '。' : '') : ''), act: NAMES.stop };
    }
    if (/失敗/.test(q)) return { focus: 'fail', win: null, text: '失敗 ' + tally('fail', null).fail + '。', act: NAMES.fail };
    if (/手作業|人/.test(q)) return { focus: 'manual', win: null, text: '手作業 ' + tally('manual', null).manual + '。', act: NAMES.manual };
    var low = q.toLowerCase(), hit = null;
    V.host.interfaces.forEach(function (it) {
      var link = V.links.filter(function (l) { return l.dev === it.id; })[0];
      var keys = [it.name, it.id, it.kind, link ? link.tag : ''].concat(it.kind === 'wifi_monitor' ? ['無線', '電波', 'wifi'] : it.kind === 'hackrf' ? ['sdr', 'hackrf', '周波数'] : it.kind === 'lab_mock' ? ['実験室', '模擬', 'mock'] : []);
      if (!hit && keys.some(function (k) { return k && low.indexOf(k.toLowerCase()) >= 0; })) hit = it;
    });
    if (hit) return { focus: 'dev:' + hit.id, win: null, text: hit.name + ' で実行 ' + (tally('dev:' + hit.id, null).dev[hit.id] || 0) + ' 回。', act: hit.name };
    var tg = V.targets.filter(function (t) { return low.indexOf(t.name.toLowerCase()) >= 0 || low.indexOf(t.id.toLowerCase()) >= 0; })[0];
    if (tg) return { focus: 'asset:' + tg.id, win: null, text: tg.name + ' へ実行 ' + (tally('asset:' + tg.id, null).asset[tg.id] || 0) + ' 回。発見 ' + countFindings(tg.id) + '。', act: tg.name };
    return { keep: true, text: '発見、止めた、口の名前、時刻で聞けます。' };
  }
  function actLabel(a) {
    var parts = [];
    var f = a.finding && findingById(a.finding);
    if (f) parts.push(f.badge);
    if (a.focus) parts.push(focusName(a.focus));
    if (a.win) parts.push(winLabel(a.win));
    return parts.length ? parts.join('　') : '全体';
  }
  function ask(q) {
    q = String(q || '').trim();
    if (!q) return;
    var wait = { who: 'ai', text: '…', wait: true };
    set({ msgs: state.msgs.concat([{ who: 'me', text: q }, wait]) });
    var screen = { focus: state.focus, win: state.win, finding: state.finding };
    post('api/ask', { q: q, screen: screen, run: V && V.run ? V.run.id : null }).catch(function () { return { fallback: true }; }).then(function (r) {
      var patch = {}, reply;
      if (r.fallback || !r.text) {
        var a = answer(q);
        reply = { who: 'ai', text: a.text, act: a.act || '' };
        if (!a.keep) { patch.focus = a.focus; patch.win = a.win; patch.finding = a.finding || null; }
      } else {
        reply = { who: 'ai', text: r.text, act: '' };
        if (r.act) {
          patch.focus = r.act.focus || null; patch.win = r.act.win || null; patch.finding = r.act.finding || null;
          reply.act = actLabel(r.act);
        }
      }
      patch.msgs = state.msgs.map(function (m) { return m === wait ? reply : m; }).slice(-40);
      set(patch);
    });
  }

  // ---- 最初に 1 回だけ ----
  $('clear').addEventListener('click', function () { set({ focus: null, win: null, finding: null }); });
  $('ask').addEventListener('submit', function (ev) {
    ev.preventDefault();
    ask($('draft').value);
    $('draft').value = '';
  });
  $('stopAll').addEventListener('click', stopAll);
  function chat(open) {
    document.body.classList.toggle('chat-open', open);
    $('chatToggle').setAttribute('aria-expanded', String(open));
    if (open) $('draft').focus();
  }
  $('chatToggle').addEventListener('click', function () { chat(!document.body.classList.contains('chat-open')); });
  $('chatClose').addEventListener('click', function () { chat(false); });
  document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') chat(false); });
  window.addEventListener('resize', fit);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { render(); });
  fit();
  load();
  listen();
  setInterval(head, 1000);
})();
