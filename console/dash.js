// Yatimata dashboard.
// Lists the projects (each is one scope and its records, with its own kernel) and their run history.
// When the server allows writes ([console] setup_writes, or the setup key), it can also create, rename and delete
// projects, start and stop a project's kernel, and start a run. Stopping a run is done on the run screen.
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var D = null;          // the last list read
  var seenAt = 0;
  var TOKEN = document.querySelector('meta[name="yatimata-token"]').content;
  var editing = null;    // id of the project being renamed (no redraw meanwhile)
  var pending = {};      // projects waiting for a start/stop reply (id -> 'Starting…' etc.)
  var goals = {};        // goals being typed (id -> text), kept so a redraw does not lose them
  var typing = false;    // a goal is being typed (no redraw meanwhile)

  // Start or stop a kernel, or start a run: ask the console server to do what a terminal would.
  function act(p, what, body, label) {
    pending[p.id] = label;
    render();
    post('api/projects/' + what, body).then(function () { $('notice').textContent = ''; })
      .catch(function (e) { $('notice').textContent = p.name + ': ' + e.message; })
      .then(function () { delete pending[p.id]; typing = false; load(); });
  }

  function post(path, body) {
    // When opened from the `yatimata setup` URL, send its setup key too (remembered for this tab only).
    var key = '';
    try { key = sessionStorage.getItem('yatimata-setup-key') || ''; } catch (e) { /* optional */ }
    return fetch(path, { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'X-Yatimata-Token': TOKEN, 'X-Yatimata-Setup': key }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || 'Request failed'); return j; }); });
  }
  var PENCIL = 'M4 20h4L19 9l-4-4L4 16v4z M13 7l4 4';
  var TRASH = 'M4 7h16 M9 7V4h6v3 M6 7l1 13h10l1-13 M10 11v6 M14 11v6';
  var deleting = null;   // id of the project whose delete confirmation is showing
  var GEAR = 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z';
  function icon(d) {
    var NS = 'http://www.w3.org/2000/svg', s = document.createElementNS(NS, 'svg'), p = document.createElementNS(NS, 'path');
    s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('width', '16'); s.setAttribute('height', '16'); s.setAttribute('aria-hidden', 'true');
    s.setAttribute('fill', 'none'); s.setAttribute('stroke', 'currentColor'); s.setAttribute('stroke-width', '2'); s.setAttribute('stroke-linecap', 'round'); s.setAttribute('stroke-linejoin', 'round');
    p.setAttribute('d', d); s.appendChild(p);
    return s;
  }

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
  var STATUS = { running: 'Running', stopped: 'Stopped', done: 'Done', failed: 'Failed' };
  function statusOf(r) { return r.stopReason === 'goal_reached' ? 'Goal reached' : STATUS[r.status] || r.status; }
  var KINDS = [['verified', 'Verified'], ['review', 'Review'], ['candidate', 'Candidate'], ['duplicate', 'Duplicate'], ['rejected', 'Rejected']];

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
    var h2 = el('h2', null, p.name);
    if (editing === p.id) {
      // Rename. Saving writes [project] name in that project's harness.toml.
      h2.textContent = '';
      var f = el('form', 'renameForm'), inp = el('input');
      inp.type = 'text'; inp.maxLength = 40; inp.value = p.name; inp.setAttribute('aria-label', 'Project name');
      var ok = el('button', 'btn', 'Save'); ok.type = 'submit';
      var no = el('button', 'btn ghost', 'Cancel'); no.type = 'button';
      no.addEventListener('click', function () { editing = null; render(); });
      f.appendChild(inp); f.appendChild(ok); f.appendChild(no);
      f.addEventListener('submit', function (ev) {
        ev.preventDefault();
        post('api/projects/rename', { id: p.id, name: inp.value }).then(function () { editing = null; load(); }).catch(function (e) { $('notice').textContent = e.message; });
      });
      h2.appendChild(f);
      setTimeout(function () { inp.focus(); inp.select(); }, 0);
    } else if (D.writable) {
      var rn = el('button', 'rename'); rn.type = 'button'; rn.title = 'Rename'; rn.setAttribute('aria-label', 'Rename ' + p.name);
      rn.appendChild(icon(PENCIL));
      rn.addEventListener('click', function () { editing = p.id; render(); });
      h2.appendChild(rn);
      // Delete (moves the project to projects/.trash). Not for the demo, and only when it is stopped.
      if (!p.demo && p.id !== 'main') {
        var rm = el('button', 'rename'); rm.type = 'button'; rm.title = 'Delete'; rm.setAttribute('aria-label', 'Delete ' + p.name);
        rm.appendChild(icon(TRASH));
        rm.addEventListener('click', function () { deleting = deleting === p.id ? null : p.id; render(); });
        h2.appendChild(rm);
      }
    }
    head.appendChild(h2);
    head.appendChild(el('span', 'tag ' + (active ? 'live' : p.up ? '' : 'off'), active ? 'Running' : p.up ? 'Idle' : 'Off'));
    if (p.demo && p.name !== 'Demo') head.appendChild(el('span', 'tag', 'Demo'));
    if (p.up) {
      head.appendChild(el('span', 'tag', 'Scope: ' + p.ceiling.label));
      head.appendChild(el('span', 'meta', 'Targets ' + p.targets + ' · Interfaces ' + p.interfaces.length + ' · Runs ' + p.totalRuns + ' · Verified ' + p.totalVerified));
    }
    head.appendChild(el('span', 'grow'));
    // Per-project settings (scope and start). The demo has none.
    if (!p.demo) {
      var cfg = el('a', 'btn ghost');
      cfg.href = 'p/' + encodeURIComponent(p.id) + '/setup';
      cfg.title = 'Scope and start for ' + p.name;
      cfg.appendChild(icon(GEAR));
      cfg.appendChild(document.createTextNode('Settings'));
      head.appendChild(cfg);
    }
    if (deleting === p.id) {
      var sure = el('span', 'confirm');
      sure.appendChild(document.createTextNode(p.up ? 'Stop it first.' : 'Delete ' + p.name + '? It moves to projects/.trash.'));
      if (!p.up) {
        var yes = el('button', 'btn', 'Delete'); yes.type = 'button';
        yes.addEventListener('click', function () {
          deleting = null;
          post('api/projects/delete', { id: p.id }).then(function () { $('notice').textContent = ''; load(); }).catch(function (e) { $('notice').textContent = p.name + ': ' + e.message; render(); });
        });
        sure.appendChild(yes);
      }
      var keep = el('button', 'btn ghost', 'Cancel'); keep.type = 'button';
      keep.addEventListener('click', function () { deleting = null; render(); });
      sure.appendChild(keep);
      head.appendChild(sure);
    }
    // Start and stop the kernel. Shown only when the screen may write.
    if (D.writable) {
      if (pending[p.id]) {
        head.appendChild(el('span', 'meta', pending[p.id]));
      } else if (!p.up) {
        var up = el('button', 'btn', 'Start'); up.type = 'button';
        up.title = 'Same as: ' + p.startCmd;
        up.addEventListener('click', function () { act(p, 'start', { id: p.id }, 'Starting…'); });
        head.appendChild(up);
      } else if (!(p.id === 'main')) {
        // Stopping takes two presses (it also stops a running run).
        var dn = el('button', 'btn ghost', 'Stop'); dn.type = 'button';
        dn.addEventListener('click', function () {
          if (dn.dataset.sure) return act(p, 'stop', { id: p.id }, 'Stopping…');
          dn.dataset.sure = '1'; dn.textContent = active ? 'Stop the run too?' : 'Press again to stop';
          setTimeout(function () { delete dn.dataset.sure; dn.textContent = 'Stop'; }, 4000);
        });
        head.appendChild(dn);
      }
    }
    var open = el('a', 'btn' + (active ? '' : ' ghost'), active ? 'Open run' : 'Open');
    open.href = 'p/' + encodeURIComponent(p.id) + '/';
    head.appendChild(open);
    box.appendChild(head);

    if (!p.up) {
      var d = el('p', 'down', D.writable ? 'Not running. Press Start, or run:' : 'Not running. Run:');
      d.appendChild(el('code', null, p.startCmd));
      if (D.writable && !p.demo) {
        if (!p.hasScope) d.appendChild(el('span', 'second', 'Set the scope in Settings first.'));
      } else if (!p.demo) {
        var d2 = el('span', 'second', 'To set it up first:');
        d2.appendChild(el('code', null, p.setupCmd));
        d.appendChild(d2);
      }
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
    if (!active && D.writable && !pending[p.id]) {
      var rf = el('form', 'runForm'), gi = el('input'), go = el('button', 'btn', 'Start run');
      gi.type = 'text'; gi.maxLength = 400; gi.placeholder = 'Goal of the run, in one line'; gi.setAttribute('aria-label', 'Goal for a new run in ' + p.name);
      gi.value = goals[p.id] || '';
      gi.addEventListener('input', function () { goals[p.id] = gi.value; typing = true; });
      gi.addEventListener('blur', function () { typing = false; });
      go.type = 'submit';
      rf.appendChild(gi); rf.appendChild(go);
      rf.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (!gi.value.trim()) return;
        var goal = gi.value; goals[p.id] = '';
        act(p, 'run', { id: p.id, goal: goal }, 'Starting run…');
      });
      box.appendChild(rf);
    }
    if (!p.runs.length) {
      var e0 = el('div', 'empty', D.writable ? 'No runs yet.' : 'No runs yet. Start one with: ');
      if (!D.writable) e0.appendChild(el('code', null, p.runCmd));
      box.appendChild(e0);
      return box;
    }
    var table = el('table');
    var hr = el('tr');
    [['Started', 'c-when'], ['Goal', ''], ['Status', 'c-state'], ['Elapsed', 'num opt c-num'], ['Calls', 'num c-num'], ['Blocked', 'num c-num'], ['Findings', 'c-find']].forEach(function (h) { hr.appendChild(el('th', h[1], h[0])); });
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
    if (p.totalRuns > p.runs.length) box.appendChild(el('div', 'more', (p.totalRuns - p.runs.length) + ' more (showing the latest ' + p.runs.length + ')'));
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
    t.appendChild(stat(running, 'Running', running > 0));
    t.appendChild(stat(ps.length, 'Projects'));
    t.appendChild(stat(sum(function (p) { return p.totalVerified; }), 'Verified findings'));
    t.appendChild(stat(review, 'Awaiting review'));
    var box = $('projects');
    box.textContent = '';
    // Running ones first. Otherwise in list order (projects, then the demo).
    ps.slice().sort(function (a, b) {
      var ra = a.up && a.activeRun ? 0 : 1, rb = b.up && b.activeRun ? 0 : 1;
      return ra - rb;
    }).forEach(function (p) { box.appendChild(project(p)); });
    tick();
  }

  // The clock and progress of the active run advance without waiting for a reload.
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
      // When the screen may not write, show how to allow it instead of the create button.
      var writable = !!j.writable;
      $('createOpen').hidden = !writable || !$('createForm').hidden;
      $('createAsk').hidden = !writable;
      $('createHelp').textContent = writable ? '' : 'Read-only. To manage projects from this screen, set [console] setup_writes = true in config/harness.toml and restart.';
      // While a name or goal is being typed, do not redraw (the input would be lost).
      if (editing || typing || deleting) return;
      $('notice').textContent = '';
      render();
    }).catch(function () {
      $('notice').textContent = 'Cannot reach the console server. Showing the last data read.';
    });
  }

  // Start the guided setup in the assistant panel (it asks what to test and proposes a project to confirm).
  $('createAsk').addEventListener('click', function () { if (window.yatimataAsk) window.yatimataAsk('I want to set up a new project.'); });
  var form = $('createForm');
  $('createOpen').addEventListener('click', function () { form.hidden = false; $('createOpen').hidden = true; $('newName').focus(); });
  $('createCancel').addEventListener('click', function () { form.hidden = true; $('createOpen').hidden = false; $('createNote').textContent = ''; });
  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    post('api/projects/create', { name: $('newName').value, defaults: $('newDefaults').checked }).then(function () {
      form.reset(); form.hidden = true; $('createOpen').hidden = false; $('createNote').textContent = '';
      load();
    }).catch(function (e) { $('createNote').textContent = e.message; });
  });

  load();
  setInterval(function () { if (!document.hidden) load(); }, 3000);
  setInterval(tick, 1000);
})();
