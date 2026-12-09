// Yatimata ダッシュボード。
// プロジェクト(設定・記録・許可範囲の 1 組。核を 1 つずつ持つ)の一覧と、それぞれの実行の履歴を出す。
// 読み取りだけ。実行を始めるのも止めるのも、ここからはしない(止めるのは、それぞれの実行画面)。
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var D = null;          // 最後に読めた一覧
  var seenAt = 0;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function pad(n) { return (n < 10 ? '0' : '') + n; }
  function clock(ms) {
    var s = Math.max(0, Math.floor(ms / 1000));
    var h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
    return (h ? h + ':' + pad(m) : m) + ':' + pad(s % 60);
  }
  function when(ms) {
    var d = new Date(ms), now = new Date();
    var day = d.toDateString() === now.toDateString() ? '' : (d.getMonth() + 1) + '/' + d.getDate() + ' ';
    return day + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }
  var STATUS = { running: '実行中', stopped: '停止', done: '完了', failed: '失敗' };
  function statusOf(r) { return r.stopReason === 'goal_reached' ? '目標達成' : STATUS[r.status] || r.status; }
  var KINDS = [['verified', '確定'], ['review', '要確認'], ['candidate', '候補'], ['duplicate', '重複'], ['rejected', '棄却']];

  function runLink(p, r) { return 'p/' + encodeURIComponent(p.id) + '/?run=' + encodeURIComponent(r.id); }

  function cell(tr, cls, href, kids) {
    var td = el('td', cls), a = el('a');
    a.href = href;
    (Array.isArray(kids) ? kids : [kids]).forEach(function (k) { a.appendChild(typeof k === 'string' ? document.createTextNode(k) : k); });
    td.appendChild(a);
    tr.appendChild(td);
    return td;
  }

  function project(p) {
    var active = p.up && p.runs ? p.runs.filter(function (r) { return r.running; })[0] : null;
    var box = el('section', 'project' + (active ? ' live' : ''));
    var head = el('div', 'head');
    head.appendChild(el('h2', null, p.name));
    head.appendChild(el('span', 'tag ' + (active ? 'live' : p.up ? '' : 'off'), active ? '実行中' : p.up ? '待機中' : '起動していない'));
    if (p.demo && p.name !== 'お試し') head.appendChild(el('span', 'tag', 'お試し'));
    if (p.up) {
      head.appendChild(el('span', 'tag', p.ceiling.label));
      head.appendChild(el('span', 'meta', '検査対象 ' + p.targets + '　口 ' + p.interfaces.length + '　実行 ' + p.totalRuns + '　確定した発見 ' + p.totalVerified));
    }
    head.appendChild(el('span', 'grow'));
    var open = el('a', 'btn' + (active ? '' : ' ghost'), active ? '実行画面を開く' : '開く');
    open.href = 'p/' + encodeURIComponent(p.id) + '/';
    head.appendChild(open);
    box.appendChild(head);

    if (!p.up) {
      var d = el('p', 'down', '核が起動していません。この機械の端末で:');
      d.appendChild(el('code', null, p.startCmd));
      box.appendChild(d);
      return box;
    }
    if (active) {
      var now = el('a', 'now');
      now.href = 'p/' + encodeURIComponent(p.id) + '/';
      var line = el('div', 'line');
      line.appendChild(el('span', 'goal', active.goal || active.id));
      var ck = el('span', 'clock');
      ck.dataset.started = active.elapsedMs;
      ck.dataset.budget = active.budgetMs;
      line.appendChild(ck);
      now.appendChild(line);
      var bar = el('div', 'bar');
      bar.appendChild(el('i'));
      now.appendChild(bar);
      box.appendChild(now);
    }
    if (!p.runs.length) {
      box.appendChild(el('div', 'empty', 'まだ実行がありません。目的を書いて始めます: bin/yatimata run start --goal "…"'));
      return box;
    }
    var table = el('table');
    var hr = el('tr');
    [['開始', 'c-when'], ['目的', ''], ['状態', 'c-state'], ['経過', 'num opt c-num'], ['実行', 'num c-num'], ['止めた', 'num c-num'], ['発見', 'c-find']].forEach(function (h) { hr.appendChild(el('th', h[1], h[0])); });
    var thead = el('thead'); thead.appendChild(hr); table.appendChild(thead);
    var body = el('tbody');
    p.runs.forEach(function (r) {
      var tr = el('tr', 'run'), href = runLink(p, r);
      cell(tr, 'mono', href, when(r.startedMs));
      cell(tr, 'goal', href, r.goal || r.id);
      cell(tr, '', href, statusOf(r));
      cell(tr, 'num opt', href, clock(r.elapsedMs));
      cell(tr, 'num', href, String(r.calls));
      cell(tr, 'num stops' + (r.stops ? ' has' : ''), href, String(r.stops));
      var badges = KINDS.filter(function (k) { return r.findings[k[0]]; }).map(function (k) { return el('span', 'badge ' + k[0], k[1] + ' ' + r.findings[k[0]]); });
      cell(tr, '', href, badges.length ? badges : '—');
      body.appendChild(tr);
    });
    table.appendChild(body);
    box.appendChild(table);
    if (p.totalRuns > p.runs.length) box.appendChild(el('div', 'more', 'ほかに ' + (p.totalRuns - p.runs.length) + ' 件(新しい順に ' + p.runs.length + ' 件を出しています)'));
    return box;
  }

  function stat(n, label, live) {
    var s = el('div', 'stat' + (live ? ' live' : ''));
    s.appendChild(el('b', null, String(n)));
    s.appendChild(el('span', null, label));
    return s;
  }

  function render() {
    var ps = D.projects;
    var up = ps.filter(function (p) { return p.up; });
    var sum = function (f) { return up.reduce(function (a, p) { return a + f(p); }, 0); };
    var running = sum(function (p) { return p.runs.filter(function (r) { return r.running; }).length; });
    var review = sum(function (p) { return p.runs.reduce(function (a, r) { return a + (r.findings.review || 0); }, 0); });
    var t = $('totals');
    t.textContent = '';
    t.appendChild(stat(running, '実行中', running > 0));
    t.appendChild(stat(ps.length, 'プロジェクト'));
    t.appendChild(stat(sum(function (p) { return p.totalVerified; }), '確定した発見'));
    t.appendChild(stat(review, '人の確認待ち(最近の実行)'));
    var box = $('projects');
    box.textContent = '';
    // 動いているものを上に。あとは並びのまま(既定、追加したもの、お試し)。
    ps.slice().sort(function (a, b) {
      var ra = a.up && a.activeRun ? 0 : 1, rb = b.up && b.activeRun ? 0 : 1;
      return ra - rb;
    }).forEach(function (p) { box.appendChild(project(p)); });
    tick();
  }

  // 動いている実行の時計と進み具合は、読み直しを待たずに進める。
  function tick() {
    var add = performance.now() - seenAt;
    Array.prototype.forEach.call(document.querySelectorAll('.clock'), function (c) {
      var ms = Number(c.dataset.started) + add, budget = Number(c.dataset.budget);
      c.textContent = clock(ms) + ' / ' + clock(budget);
      var bar = c.closest('.now').querySelector('.bar i');
      bar.style.transform = 'scaleX(' + Math.min(1, budget > 0 ? ms / budget : 0).toFixed(4) + ')';
    });
  }

  function load() {
    fetch('api/projects', { cache: 'no-store' }).then(function (r) { return r.json(); }).then(function (j) {
      D = j; seenAt = performance.now();
      $('notice').textContent = '';
      render();
    }).catch(function () {
      $('notice').textContent = '画面のサーバに届きません。表示は最後に読めた内容です。';
    });
  }

  load();
  setInterval(function () { if (!document.hidden) load(); }, 3000);
  setInterval(tick, 1000);
})();
