// Yatimata Console: the run screen.
// The whole screen state is three values in `state`: focus (filter by interface or kind), win (time window) and
// finding (the opened finding). The findings list, the diagram, the timeline and the assistant change only these.
// Records are read from /api/view. The only requests this page sends are Stop all and questions to the assistant.
(function () {
  'use strict';
  var TOKEN = document.querySelector('meta[name="yatimata-token"]').content;
  var V = null;          // view model built from the records (/api/view)
  var seenAt = 0;        // when V arrived (performance.now)
  var down = false;      // the kernel cannot be reached
  var meta = function (n) { var m = document.querySelector('meta[name="' + n + '"]'); return m ? m.content : ''; };
  var DEMO = meta('yatimata-demo') === '1';
  var PROJECT = meta('yatimata-project');
  var DOWN_MSG = 'Not running. Showing the last records read.';
  var state = { focus: null, win: null, finding: null, msgs: [] };
  var T = { unit: 1, cols: 60, per: 1 };   // timeline scale
  // ?run=<run id> opens a past run. Without it: the active run, or else the last one.
  var RUN = (function () { var m = /[?&]run=([A-Za-z0-9._-]+)/.exec(location.search); return m ? '?run=' + m[1] : ''; })();

  var RGB = { pass: '76,141,255', stop: '232,71,46', manual: '237,237,237', fail: '92,92,92' };
  var NAMES = { stop: 'Blocked', manual: 'Manual', fail: 'Failed' };
  var SVG = 'http://www.w3.org/2000/svg';
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function pad(n) { return n < 10 ? '0' + n : String(n); }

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
    if (!focus) return 'All';
    if (NAMES[focus]) return NAMES[focus];
    var x = focus.indexOf('dev:') === 0 ? ifaceById(focus.slice(4)) : targetById(focus.slice(6));
    return x ? x.name : focus;
  }
  function set(patch) { Object.keys(patch).forEach(function (k) { state[k] = patch[k]; }); render(); }
  function toggleFocus(f) { set({ focus: state.focus === f ? null : f, finding: null }); }

  // Rebuilt whenever the records change.
  function build() {
    var run = V.run;
    $('runId').textContent = run ? run.id : 'No run';
    $('runId').title = run ? run.goal : '';
    $('ceiling').textContent = 'Scope: ' + V.ceiling.label;
    $('hostName').textContent = V.host.name;
    var jc = V.jobCounts || {}, total = 0;
    Object.keys(jc).forEach(function (k) { total += jc[k]; });
    $('jobLine').textContent = total ? ' · Jobs ' + ((jc.done || 0) + (jc.exhausted || 0)) + ' / ' + total : '';

    // Left: interfaces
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
      b.appendChild(el('span', 'mono', it.detail + (it.state && it.state !== 'ok' ? ' · ' + it.state : '')));
      b.addEventListener('click', function () { toggleFocus('dev:' + it.id); });
      ifs.appendChild(b);
    });

    // Centre: targets
    var box = $('targets');
    box.textContent = '';
    var roomy = !V.subject && V.targets.filter(function (t) { return t.role !== 'band'; }).length <= 2 && V.targets.length <= 3;
    // When every target is a surface of one device, show that device's name once, as the column heading.
    box.classList.toggle('framed', !!V.subject);
    if (V.subject) {
      var hd = el('div', 'subject');
      hd.appendChild(el('span', 'label', V.subject.label));
      hd.appendChild(el('span', 'name', V.subject.name));
      box.appendChild(hd);
    }
    // With many cards, pack them tighter so they do not run into the top band or the timeline.
    var dense = V.targets.length > 4;
    box.classList.toggle('dense', dense);
    V.targets.forEach(function (t) {
      // A receive band is not a target, so it gets a different look.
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

    nowPanel();
    quotaPanel();

    // Right: findings
    var list = $('findings');
    var top = list.scrollTop;
    list.textContent = '';
    $('nFindings').textContent = V.findings.length;
    if (!V.findings.length) list.appendChild(el('div', 'empty', run ? 'None yet' : 'No run'));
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
      body.appendChild(el('span', 'where', (t ? t.name : f.asset) + ' · ' + clockAt(Math.floor(f.t / 60000))));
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

    // Bottom: the timeline frame. Its width is the time limit. The scale is chosen so there are at most 120 columns.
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
      btn.setAttribute('aria-label', clockAt(Number(btn.dataset.a)) + ', ' + (Number(btn.dataset.b) - Number(btn.dataset.a) + 1) + ' min');
    });
    $('axisStart').textContent = run ? clockAt(0) : '';
    $('axisEnd').textContent = run ? clockAt(budgetMin) : '';

    // Drop the filter when it points at something no longer in the records.
    if (state.finding && !findingById(state.finding)) state.finding = null;
    if (state.focus && !NAMES[state.focus] && focusName(state.focus) === state.focus) state.focus = null;
  }

  // Position inside the stage. The stage is scaled with a transform, so walk the offsets.
  function place(node) {
    var x = 0, y = 0, n = node;
    while (n && n.id !== 'stage') { x += n.offsetLeft; y += n.offsetTop; n = n.offsetParent; }
    return { x: x, y: y, w: node.offsetWidth, h: node.offsetHeight };
  }

  // Wires from targets to interfaces. Only interfaces that sent input to a target get an arrowhead on the target side too.
  function drawWires(c, has) {
    var svg = $('wires'), ports = $('ports');
    svg.textContent = ''; ports.textContent = '';
    if (!V) return;
    var o = { x: 280, y: 136 };   // position of #wires in style.css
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
      if (l.both) port.title = 'Input sent to the target';
      ports.appendChild(port);
    });
  }

  // Bottom right: running jobs (recent jobs when nothing is running).
  var KIND = { explore: 'Explore', verify: 'Verify', plan: 'Plan' };
  function nowPanel() {
    var jobs = V.jobs || [];
    var live = jobs.filter(function (j) { return j.status === 'running'; });
    var show = live.length ? live : jobs.slice(-4).reverse();
    $('nowTitle').textContent = live.length ? 'Running jobs ' + live.length : 'Recent jobs';
    var box = $('nowList');
    box.textContent = '';
    if (!show.length) { box.appendChild(el('div', 'none', V.run ? 'No jobs yet' : 'No run')); return; }
    show.slice(0, 4).forEach(function (j) {
      var row = el('div', 'job' + (j.status === 'running' ? ' live' : ''));
      row.appendChild(el('span', 'k', KIND[j.kind] || j.kind || 'Job'));
      row.appendChild(el('span', 'o', j.objective || j.id));
      row.appendChild(el('span', 'a', NAMES['asset:' + j.asset] || ''));
      row.title = (j.objective || '') + (j.status ? '(' + j.status + ')' : '');
      box.appendChild(row);
    });
  }

  // Bottom right: what this run has used so far (model tokens by role, device time). No budgets shown.
  function k(n) { return n >= 10000 ? Math.round(n / 1000) + 'k' : n >= 1000 ? (n / 1000).toFixed(1) + 'k' : String(n || 0); }
  function quotaPanel() {
    var box = $('quota');
    box.textContent = '';
    var u = V && V.usage;
    if (!u) { box.appendChild(el('div', 'none', 'No run')); return; }
    var big = el('div', 'big'); big.appendChild(el('b', null, k(u.tokens))); big.appendChild(el('span', null, ' tokens'));
    box.appendChild(big);
    [['Planner', u.planner], ['Worker', u.worker], ['Verifier', u.verifier], ['Assistant', u.assistant]].forEach(function (r) {
      if (!r[1]) return;
      var row = el('div', 'urow'); row.appendChild(el('span', null, r[0])); row.appendChild(el('b', null, k(r[1])));
      box.appendChild(row);
    });
    var dev = el('div', 'urow'); dev.appendChild(el('span', null, 'Device time')); dev.appendChild(el('b', null, span(u.deviceMs || 0)));
    box.appendChild(dev);
  }

  // Redrawn whenever the state or the records change.
  function render() {
    if (!V) return;
    var c = tally(state.focus, state.win);
    var has = !!(state.focus || state.win);
    // Requests that left through this machine's interfaces (manual ones included).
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

    // Timeline. One column is T.unit minutes. When a column is busy, one square stands for several calls.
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
    $('axisScale').textContent = per > 1 || T.unit > 1 ? '■ ' + per + ' calls · 1 col = ' + T.unit + ' min' : '';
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
    if (f) labels.push(f.badge + ' · ' + focusName(state.focus));
    else if (state.focus) labels.push(focusName(state.focus));
    if (state.win) labels.push(winLabel(state.win));
    $('filter').className = 'abs' + (has ? ' on' : '');
    $('filterLabel').textContent = labels.join(' · ');
    $('filterCounts').textContent = 'Passed ' + c.pass + ' · Blocked ' + c.stop + ' · Failed ' + c.fail + ' · Manual ' + c.manual;

    var box = $('msgs');
    box.textContent = '';
    state.msgs.slice().reverse().forEach(function (m) {
      var node = el('div', 'msg ' + m.who + (m.wait ? ' wait' : ''));
      if (m.who === 'me') { node.textContent = m.text; }
      else {
        node.appendChild(el('div', null, m.text));
        if (m.act) node.appendChild(el('div', 'act', 'View: ' + m.act));
      }
      box.appendChild(node);
    });
    head();
  }

  // Top band. The clock advances every second.
  function head() {
    var run = V && V.run;
    var live = !!(run && run.running) && !down;
    $('setupLink').hidden = DEMO;
    $('projTag').textContent = PROJECT;
    $('projTag').hidden = !PROJECT;
    if (run) {
      var ms = run.elapsedMs + (live ? performance.now() - seenAt : 0);
      $('clock').textContent = span(Math.min(ms, live ? Infinity : ms)) + ' / ' + span(run.budgetMs);
    } else $('clock').textContent = '';
    var btn = $('stopAll');
    if (!btn.dataset.busy) {
      btn.disabled = !live;
      btn.textContent = run && !run.running ? 'Stopped' : 'Stop all';
    }
  }

  function fit() {
    var narrow = window.innerWidth < 1440;
    document.body.classList.toggle('narrow', narrow);
    var w = narrow ? 1320 : 1680;
    var k = Math.min(window.innerWidth / w, window.innerHeight / 896);
    $('stage').style.transform = 'translate(' + Math.max(0, (window.innerWidth - w * k) / 2) + 'px, 0) scale(' + k + ')';
  }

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

  // Stop all: the same path as the CLI's `run stop`. No confirmation step.
  function stopAll() {
    var btn = $('stopAll');
    btn.dataset.busy = '1';
    btn.disabled = true;
    btn.textContent = 'Stopping';
    post('api/stop').then(function () { $('notice').textContent = 'Stop requested.'; }, function (e) { $('notice').textContent = 'Could not stop: ' + e.message; })
      .then(function () { delete btn.dataset.busy; load(); });
  }

  // Assistant: /api/ask answers when a model can be used. The model gets two tools only: read the records, switch the view.
  // When it cannot (no model assigned, quota exhausted, refusal), the panel says the assistant is unavailable.
  function actLabel(a) {
    var parts = [];
    var f = a.finding && findingById(a.finding);
    if (f) parts.push(f.badge);
    if (a.focus) parts.push(focusName(a.focus));
    if (a.win) parts.push(winLabel(a.win));
    return parts.length ? parts.join(' · ') : 'All';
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
        reply = { who: 'ai', text: 'The assistant is unavailable right now.', act: '' };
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
