// Assistant panel for the dashboard, settings and monitor pages.
// It can read the current settings (server side, identifiers redacted) and propose values for the form
// on screen. It never saves: the operator reviews the form and presses Save.
(function () {
  'use strict';
  var meta = document.querySelector('meta[name="yatimata-token"]');
  if (!meta) return;
  var TOKEN = meta.content;
  var PAGE = document.body.getAttribute('data-page') || '';

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  var panel = el('aside'); panel.id = 'assist'; panel.setAttribute('aria-label', 'Assistant');
  panel.appendChild(el('div', 'ahead', 'Assistant'));
  var msgs = el('div', 'amsgs'); msgs.setAttribute('aria-live', 'polite');
  panel.appendChild(msgs);
  var form = el('form'), input = el('input'), send = el('button', null, '↑');
  input.type = 'text'; input.maxLength = 400; input.placeholder = 'Ask'; input.autocomplete = 'off'; input.setAttribute('aria-label', 'Ask the assistant');
  send.type = 'submit'; send.setAttribute('aria-label', 'Send');
  form.appendChild(input); form.appendChild(send);
  panel.appendChild(form);
  document.body.appendChild(panel);
  document.body.classList.add('has-assist');

  // The form the operator is looking at: names and types only. Values and secrets stay here.
  function fields() {
    var out = [], seen = {};
    Array.prototype.forEach.call(document.querySelectorAll('main form [name], #createForm [name]'), function (f) {
      var type = f.tagName === 'TEXTAREA' ? 'textarea' : f.tagName === 'SELECT' ? 'select' : f.type;
      if (!f.name || seen[f.name] || f.disabled || f.readOnly) return;
      if (type !== 'text' && type !== 'textarea' && type !== 'checkbox' && type !== 'select') return;
      seen[f.name] = 1;
      out.push({ name: f.name, type: type });
    });
    return out;
  }
  function section() {
    var cur = document.querySelector('#steps [aria-current="true"] .name');
    return cur ? cur.textContent : '';
  }
  // Put proposed values into the form. Nothing is submitted.
  function fill(values) {
    var n = 0;
    Object.keys(values || {}).forEach(function (name) {
      var f = document.querySelector('main form [name="' + name.replace(/[^A-Za-z0-9_]/g, '') + '"]');
      if (!f || f.disabled || f.readOnly || f.type === 'password') return;
      var v = values[name];
      if (f.type === 'checkbox') { if (typeof v !== 'boolean' || f.checked === v) return; f.checked = v; }
      else if (typeof v === 'string') f.value = v;
      else return;
      f.classList.add('assist-filled');
      f.dispatchEvent(new Event('input', { bubbles: true }));
      f.dispatchEvent(new Event('change', { bubbles: true }));
      n++;
    });
    return n;
  }

  function add(cls, text) { var m = el('div', 'amsg ' + cls, text); msgs.appendChild(m); msgs.scrollTop = msgs.scrollHeight; return m; }

  // The conversation so far (text only), so the assistant can ask follow-up questions.
  var history = [];

  // A project the assistant proposes. Nothing exists until the operator ticks the box and presses Create;
  // that goes through the same route as the New project form.
  function card(d) {
    var c = el('div', 'acard');
    c.appendChild(el('b', null, d.name));
    var row = function (k, v) { if (!v) return; var r = el('div', 'arow'); r.appendChild(el('span', null, k)); r.appendChild(el('code', null, v)); c.appendChild(r); };
    row('Wi-Fi AP', (d.bssid || []).join('\n'));
    row('Station', (d.mac || []).join('\n'));
    row('Channels', (d.channels || []).length ? d.band + ' · ' + d.channels.join(', ') : '');
    row('SDR', (d.sdr_rx_mhz || []).map(function (r) { return r[0] + ' - ' + r[1] + ' MHz'; }).join('\n'));
    if (PAGE !== 'dashboard') {
      var go = el('a', 'alink', 'Open the Dashboard to create it'); go.href = document.querySelector('header a') ? document.querySelector('header a').getAttribute('href') : './';
      c.appendChild(go);
      return c;
    }
    var ok = el('input'); ok.type = 'checkbox';
    var lab = el('label', 'acheck'); lab.appendChild(ok); lab.appendChild(document.createTextNode(' I am authorized to test everything listed.'));
    var btn = el('button', 'acreate', 'Create project'); btn.type = 'button'; btn.disabled = true;
    var note = el('div', 'anote');
    ok.addEventListener('change', function () { btn.disabled = !ok.checked; });
    btn.addEventListener('click', function () {
      btn.disabled = true; ok.disabled = true;
      var key = '';
      try { key = sessionStorage.getItem('yatimata-setup-key') || ''; } catch (e) { /* optional */ }
      fetch('api/projects/create', { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'X-Yatimata-Token': TOKEN, 'X-Yatimata-Setup': key },
        body: JSON.stringify({ name: d.name, defaults: true, scope: { bssid: d.bssid, mac: d.mac, band: d.band, channels: d.channels, sdr_rx_mhz: d.sdr_rx_mhz, authorized: ok.checked } }) })
        .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
        .then(function (x) {
          if (!x.ok) { note.textContent = x.j.error || 'Could not create'; btn.disabled = false; ok.disabled = false; return; }
          note.textContent = x.j.scopeError ? 'Created, but the scope was not saved: ' + x.j.scopeError : 'Created. Press Start on the project to run it.';
          btn.textContent = 'Created';
        })
        .catch(function () { note.textContent = 'Cannot reach the console server.'; btn.disabled = false; ok.disabled = false; });
    });
    c.appendChild(lab); c.appendChild(btn); c.appendChild(note);
    return c;
  }

  // Other scripts on the page can start a conversation (the dashboard's "Set up with the assistant" button).
  window.yatimataAsk = function (q) { input.value = q; if (form.requestSubmit) form.requestSubmit(); else form.dispatchEvent(new Event('submit', { cancelable: true })); };

  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var q = input.value.trim();
    if (!q) return;
    input.value = '';
    add('me', q);
    var wait = add('wait', '…');
    var past = history.slice(-12);
    history.push({ role: 'user', text: q });
    fetch('api/assist', { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'X-Yatimata-Token': TOKEN }, body: JSON.stringify({ q: q, page: PAGE, section: section(), form: fields(), history: past }) })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        wait.className = 'amsg';
        if (j.unavailable || !j.text) { wait.textContent = 'The assistant is unavailable right now.' + (j.why ? ' (' + j.why + ')' : ''); return; }
        wait.textContent = j.text;
        history.push({ role: 'assistant', text: j.text });
        if (j.draft) { msgs.appendChild(card(j.draft)); msgs.scrollTop = msgs.scrollHeight; }
        var n = j.fill ? fill(j.fill) : 0;
        if (n) wait.appendChild(el('span', 'act', 'Filled ' + n + ' field' + (n > 1 ? 's' : '') + '. Review and press Save.'));
      })
      .catch(function () { wait.className = 'amsg'; wait.textContent = 'Cannot reach the console server.'; });
  });
})();
