// Yatimata settings.
// The same page serves global settings (/settings: devices, models, monitor) and a project's settings
// (/p/<id>/setup: scope and start). State is read from api/setup/state. Writing is allowed with the setup key
// printed by `yatimata setup` (after # in the URL), or when the server has [console] setup_writes = true.
// Things that need root (model login) are not run from here: the command to type is shown instead.
(function () {
  'use strict';
  var TOKEN = document.querySelector('meta[name="yatimata-token"]').content;
  var $ = function (id) { return document.getElementById(id); };

  // The setup key is not left in the URL. It is remembered for this tab only.
  var KEY = '';
  try {
    var m = /(?:^#|&)k=([A-Za-z0-9_-]+)/.exec(location.hash);
    if (m) { sessionStorage.setItem('yatimata-setup-key', m[1]); history.replaceState(null, '', location.pathname); }
    KEY = sessionStorage.getItem('yatimata-setup-key') || '';
  } catch (e) { /* reading still works without it */ }

  var S = null;          // the last state read
  var current = null;    // id of the open section
  var dirty = false;     // input in progress (no redraw meanwhile)
  var message = null;    // result of the last save {step, text, err}

  var STATE = { ok: 'Set', todo: 'To do', warn: 'Check' };

  function el(tag, attrs, kids) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === 'text') e.textContent = attrs[k];
      else if (k === 'cls') e.className = attrs[k];
      else if (attrs[k] === true) e.setAttribute(k, '');
      else if (attrs[k] !== false && attrs[k] != null) e.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { if (c) e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return e;
  }

  function canWrite() { return !!(S && S.writable && (KEY || S.open)); }

  function load() {
    return fetch('api/setup/state', { cache: 'no-store' }).then(function (r) { return r.json(); }).then(function (j) {
      S = j;
      if (!current) {
        var first = S.steps.filter(function (s) { return s.state !== 'ok'; })[0];
        current = (first || S.steps[S.steps.length - 1]).id;
      }
      render();
    }).catch(function () {
      $('mode').textContent = 'Cannot reach the console server.';
    });
  }

  function render() {
    var mode = $('mode');
    mode.textContent = '';
    if (canWrite()) {
      mode.appendChild(document.createTextNode('Config: '));
      mode.appendChild(el('code', { cls: 'mono', text: S.configDir }));
    } else {
      mode.appendChild(document.createTextNode('Read-only. To edit here, set '));
      mode.appendChild(el('code', { cls: 'mono', text: '[console] setup_writes = true' }));
      mode.appendChild(document.createTextNode(' in config/harness.toml and restart, or run '));
      mode.appendChild(el('code', { cls: 'mono', text: 'bin/yatimata setup' }));
      mode.appendChild(document.createTextNode(' and open the URL it prints.'));
    }
    if (S.usesGlobal) {
      mode.appendChild(document.createTextNode(' · Devices and models: '));
      mode.appendChild(el('a', { href: '../../settings', cls: 'inline', text: 'global settings' }));
    }
    var nav = $('steps');
    nav.textContent = '';
    S.steps.forEach(function (s, i) {
      var b = el('button', { type: 'button', cls: 'step ' + s.state, 'aria-current': s.id === current ? 'true' : 'false' }, [
        el('span', { cls: 'num', text: s.state === 'ok' ? '✓' : String(i + 1) }),
        el('span', { cls: 'name', text: s.title }),
        el('span', { cls: 'st', text: STATE[s.state] || '' })
      ]);
      b.addEventListener('click', function () { current = s.id; dirty = false; message = null; render(); });
      nav.appendChild(b);
    });
    var d = $('detail');
    // Redrawing mid-input would lose what was typed.
    if (dirty && d.dataset.step === current) return;
    detail(d, S.steps.filter(function (s) { return s.id === current; })[0]);
  }

  function cmdRow(text) {
    var code = el('code', { text: text });
    var btn = el('button', { type: 'button', text: 'Copy' });
    btn.addEventListener('click', function () {
      var done = function () { btn.textContent = 'Copied'; setTimeout(function () { btn.textContent = 'Copy'; }, 1200); };
      if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, function () {});
      else { var r = document.createRange(); r.selectNodeContents(code); var sel = getSelection(); sel.removeAllRanges(); sel.addRange(r); }
    });
    return el('div', { cls: 'cmd' }, [code, btn]);
  }

  function detail(d, s) {
    d.textContent = '';
    d.dataset.step = s.id;
    d.appendChild(el('h2', { text: s.title }));
    d.appendChild(el('ul', { cls: 'facts' }, s.lines.map(function (l) { return el('li', { text: l }); })));
    if (s.shared) {
      // Devices and models come from global settings and are changed there.
      d.appendChild(el('div', { cls: 'actions' }, [el('a', { cls: 'btn ghost', href: '../../settings', text: 'Open global settings' })]));
    } else if (FORMS[s.id]) FORMS[s.id](d);
    if (s.cmds.length) {
      d.appendChild(el('h3', { text: 'In a terminal' }));
      s.cmds.forEach(function (c) { d.appendChild(cmdRow(c)); });
    }
    if (s.id === 'start' && s.state !== 'ok') {
      d.appendChild(el('p', { cls: 'lead', text: 'The scope is read once at start. Restart the project after changing it.' }));
    }
    if (s.id === 'general') return;   // nothing to re-check for the language
    var again = el('button', { type: 'button', cls: 'btn ghost', text: 'Refresh' });
    again.addEventListener('click', function () { dirty = false; load(); });
    var row = el('div', { cls: 'actions' }, [again]);
    if (s.id === 'run') row.appendChild(el('a', { cls: 'btn', href: './', text: 'Open run' }));
    if (message && message.step === s.id) row.appendChild(el('span', { cls: 'result' + (message.err ? ' err' : ''), text: message.text }));
    d.appendChild(row);
  }

  function post(step, path, body) {
    return fetch(path, { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'X-Yatimata-Token': TOKEN, 'X-Yatimata-Setup': KEY }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (x) {
        if (!x.ok) { message = { step: step, err: true, text: x.j.error || 'Could not save' }; }
        else {
          var t = 'Saved ' + x.j.written + '.';
          if (x.j.backup) t += ' Previous version kept as ' + x.j.backup + '.';
          message = { step: step, err: false, text: t };
          dirty = false;
        }
        return load().then(function () { if (!x.ok) { var d = $('detail'); var old = d.querySelector('.result'); if (old) old.remove(); d.querySelector('.actions').appendChild(el('span', { cls: 'result err', text: message.text })); } });
      })
      .catch(function () { message = { step: step, err: true, text: 'Cannot reach the console server' }; });
  }

  function watch(form) { form.addEventListener('input', function () { dirty = true; }); }
  function lines(text) { return text.split(/[\n,\u3001]+/).map(function (x) { return x.trim(); }).filter(Boolean); }

  var FORMS = {
    devices: function (d) {
      var det = S.detected;
      d.appendChild(el('h3', { text: 'Connected devices' }));
      if (!det.wifi.length && !det.hackrf.length) {
        d.appendChild(el('p', { cls: 'lead', text: 'No Wi-Fi adapter or HackRF One found. Plug one in and press Refresh.' }));
      }
      (det.wifiStuck || []).forEach(function (w) {
        d.appendChild(el('p', { cls: 'lead', text: 'A Wi-Fi adapter (' + w.driver + ') is on USB but has no interface: the driver failed to initialise. Replug it or give the hub more power, then press Refresh.' }));
      });
      var form = el('form');
      var have = function (kind, key, val) { return S.devices.some(function (x) { return x.kind === kind && x[key] === val; }); };
      det.wifi.forEach(function (w) {
        var box = el('input', { type: 'checkbox', name: 'wifi', value: w.iface, disabled: !!w.busy || !canWrite(), checked: !w.busy && have('wifi_monitor', 'iface', w.iface) });
        form.appendChild(el('label', { cls: 'pick' + (w.busy ? ' off' : '') }, [box, el('span', {}, [
          el('b', { text: 'Wi-Fi adapter ' + w.iface }),
          el('span', { cls: 'mono', text: (w.driver || 'unknown driver') + '  ' + w.mac }),
          el('span', { cls: 'mono', text: w.busy ? 'Unavailable: ' + w.busy : 'Monitor mode, receive only' })
        ])]));
      });
      det.hackrf.forEach(function (h) {
        var box = el('input', { type: 'checkbox', name: 'hackrf', value: h.serial, disabled: !canWrite(), checked: have('hackrf', 'serial', h.serial) });
        form.appendChild(el('label', { cls: 'pick' }, [box, el('span', {}, [
          el('b', { text: 'HackRF One' }),
          el('span', { cls: 'mono', text: h.serial }),
          el('span', { cls: 'mono', text: 'Receive only' })
        ])]));
      });
      var others = S.devices.filter(function (x) { return x.kind !== 'wifi_monitor' && x.kind !== 'hackrf'; });
      if (others.length) form.appendChild(el('p', { cls: 'lead', text: 'Kept as is: ' + others.map(function (x) { return x.id; }).join(', ') }));
      d.appendChild(form);
      if (!canWrite()) return;
      watch(form);
      var go = el('button', { type: 'submit', cls: 'btn', text: 'Save' });
      form.appendChild(el('div', { cls: 'actions' }, [go]));
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var pick = function (n) { return Array.prototype.slice.call(form.querySelectorAll('input[name="' + n + '"]:checked')).map(function (i) { return i.value; }); };
        go.disabled = true;
        post('devices', 'api/setup/devices', { wifi: pick('wifi'), hackrf: pick('hackrf') });
      });
    },

    scope: function (d) {
      var sc = S.scope;
      var arr = function (v) { return Array.isArray(v) ? v : []; };
      var ro = !canWrite();
      var form = el('form');
      var bssid = el('textarea', { name: 'bssid', spellcheck: 'false', placeholder: 'AA:BB:CC:DD:EE:01', readonly: ro });
      bssid.value = arr(sc.bssid).join('\n');
      var mac = el('textarea', { name: 'mac', spellcheck: 'false', placeholder: 'AA:BB:CC:DD:EE:10', readonly: ro });
      mac.value = arr(sc.mac).join('\n');
      var band = el('select', { name: 'band', disabled: ro }, ['2.4GHz', '5GHz'].map(function (b) { return el('option', { value: b, text: b, selected: sc.band === b }); }));
      var ch = el('input', { type: 'text', name: 'channels', placeholder: '1, 6, 11', autocomplete: 'off', readonly: ro });
      ch.value = arr(sc.channels).join(', ');
      var sdr = el('textarea', { name: 'sdr', spellcheck: 'false', placeholder: '2400 - 2483.5', readonly: ro });
      sdr.value = arr(sc.sdr_rx_mhz).map(function (r) { return r[0] + ' - ' + r[1]; }).join('\n');
      form.appendChild(el('div', { cls: 'row2' }, [
        el('label', { cls: 'field' }, ['Target Wi-Fi BSSIDs (one per line)', bssid]),
        el('label', { cls: 'field' }, ['Target station MACs (one per line)', mac])
      ]));
      form.appendChild(el('div', { cls: 'row2' }, [
        el('label', { cls: 'field' }, ['Wi-Fi band', band]),
        el('label', { cls: 'field' }, ['Channels', ch])
      ]));
      form.appendChild(el('label', { cls: 'field' }, ['SDR receive ranges (MHz, one per line)', sdr]));
      var eff = typeof sc.max_effect === 'string' ? sc.max_effect : 'passive';
      form.appendChild(el('p', { cls: 'lead', text: 'Effect ceiling: ' + (S.passiveOnly ? 'passive' : eff) + (arr(sc.lab).length ? ' · Lab targets kept: ' + arr(sc.lab).join(', ') : '') }));
      d.appendChild(form);
      if (ro) return;
      watch(form);
      // The confirmation must be ticked by hand every time.
      var okBox = el('input', { type: 'checkbox', name: 'authorized' });
      form.appendChild(el('label', { cls: 'confirm' }, [okBox, el('span', { text: 'I am authorized to test everything listed above.' })]));
      var go = el('button', { type: 'submit', cls: 'btn', text: 'Save', disabled: true });
      okBox.addEventListener('change', function () { go.disabled = !okBox.checked; });
      form.appendChild(el('div', { cls: 'actions' }, [go]));
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var bad = null;
        var ranges = sdr.value.split('\n').map(function (x) { return x.trim(); }).filter(Boolean).map(function (l) {
          var m = /^([0-9.]+)\s*[-–~\u301c]\s*([0-9.]+)$/.exec(l);
          if (!m) { bad = 'Write ranges as "2400 - 2483.5": ' + l; return null; }
          return [parseFloat(m[1]), parseFloat(m[2])];
        });
        var chans = lines(ch.value).map(function (c) { var n = parseInt(c, 10); if (!/^\d+$/.test(c)) bad = 'Channels must be numbers: ' + c; return n; });
        if (bad) { message = { step: 'scope', err: true, text: bad }; var a = d.querySelector('.actions:last-child'); var old = a.querySelector('.result'); if (old) old.remove(); a.appendChild(el('span', { cls: 'result err', text: bad })); return; }
        go.disabled = true;
        post('scope', 'api/setup/scope', { bssid: lines(bssid.value), mac: lines(mac.value), band: band.value, channels: chans, sdr_rx_mhz: ranges, authorized: okBox.checked });
      });
    },

    // Language of the console. Saving reloads the page in the chosen language.
    general: function (d) {
      var ro = !canWrite();
      var form = el('form');
      [['en', 'English'], ['ja', '日本語']].forEach(function (l) {
        var r = el('input', { type: 'radio', name: 'lang', value: l[0], checked: (S.lang || 'en') === l[0], disabled: ro });
        var lab = el('label', { cls: 'pick', 'data-raw': '1' }, [r, el('span', {}, [el('b', { text: l[1] })])]);
        form.appendChild(lab);
      });
      d.appendChild(form);
      if (ro) return;
      var go = el('button', { type: 'submit', cls: 'btn', text: 'Save' });
      form.appendChild(el('div', { cls: 'actions' }, [go]));
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        go.disabled = true;
        var lang = form.querySelector('input[name="lang"]:checked').value;
        fetch('api/setup/lang', { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'X-Yatimata-Token': TOKEN, 'X-Yatimata-Setup': KEY }, body: JSON.stringify({ lang: lang }) })
          .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || 'Could not save'); }); })
          .then(function () { location.reload(); })
          .catch(function (e) { go.disabled = false; var old = form.querySelector('.result'); if (old) old.remove(); form.querySelector('.actions').appendChild(el('span', { cls: 'result err', text: e.message })); });
      });
    },

    // Monitor: what the devices may receive while monitoring. A device-level setting.
    monitor: function (d) {
      var m = S.monitor || {}, ro = !canWrite();
      var arr = function (v) { return Array.isArray(v) ? v : []; };
      var form = el('form');
      var ch = el('input', { type: 'text', name: 'channels', placeholder: '1, 6, 11', autocomplete: 'off', readonly: ro });
      ch.value = arr(m.channels).join(', ');
      var sdr = el('textarea', { name: 'sdr', spellcheck: 'false', placeholder: '2400 - 2483.5', readonly: ro });
      sdr.value = arr(m.rx_mhz).map(function (r) { return r[0] + ' - ' + r[1]; }).join('\n');
      var mine = el('textarea', { name: 'mine', spellcheck: 'false', placeholder: 'AA:BB:CC:DD:EE:01', readonly: ro });
      mine.value = arr(m.mine).join('\n');
      var survey = el('input', { type: 'checkbox', name: 'survey', disabled: ro, checked: m.survey === true });
      var bleAdv = el('input', { type: 'checkbox', name: 'ble', disabled: ro, checked: m.ble_adv === true });
      form.appendChild(el('div', { cls: 'row2' }, [
        el('label', { cls: 'field' }, ['Wi-Fi channels', ch]),
        el('label', { cls: 'field' }, ['My APs (BSSID, one per line)', mine])
      ]));
      form.appendChild(el('label', { cls: 'field' }, ['SDR receive ranges (MHz, one per line)', sdr]));
      form.appendChild(el('label', { cls: 'pick' }, [survey, el('span', {}, [el('b', { text: 'List nearby APs' }), el('span', { cls: 'mono', text: 'BSSID, name and signal of every AP heard on these channels' })])]));
      form.appendChild(el('label', { cls: 'pick' }, [bleAdv, el('span', {}, [el('b', { text: 'Decode BLE advertising' }), el('span', { cls: 'mono', text: 'Address, name and power on 2402 / 2426 / 2480 MHz, when inside the ranges' })])]));
      d.appendChild(form);
      if (ro) return;
      watch(form);
      var okBox = el('input', { type: 'checkbox', name: 'authorized' });
      form.appendChild(el('label', { cls: 'confirm' }, [okBox, el('span', { text: 'I am allowed to receive on these channels and frequencies.' })]));
      var go = el('button', { type: 'submit', cls: 'btn', text: 'Save', disabled: true });
      okBox.addEventListener('change', function () { go.disabled = !okBox.checked; });
      form.appendChild(el('div', { cls: 'actions' }, [go]));
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var bad = null;
        var ranges = sdr.value.split('\n').map(function (x) { return x.trim(); }).filter(Boolean).map(function (l) {
          var mm = /^([0-9.]+)\s*[-–~\u301c]\s*([0-9.]+)$/.exec(l);
          if (!mm) { bad = 'Write ranges as "2400 - 2483.5": ' + l; return null; }
          return [parseFloat(mm[1]), parseFloat(mm[2])];
        });
        var chans = lines(ch.value).map(function (c) { if (!/^\d+$/.test(c)) bad = 'Channels must be numbers: ' + c; return parseInt(c, 10); });
        if (bad) { var a = d.querySelector('.actions:last-child'); var old = a.querySelector('.result'); if (old) old.remove(); a.appendChild(el('span', { cls: 'result err', text: bad })); return; }
        go.disabled = true;
        post('monitor', 'api/setup/monitor', { channels: chans, mine: lines(mine.value), rx_mhz: ranges, survey: survey.checked, ble_adv: bleAdv.checked, authorized: okBox.checked });
      });
    },

    models: function (d) {
      var ROLE = { 'gpt-planner': 'Planner', 'gpt-worker': 'Worker', 'gpt-verifier': 'Verifier', 'gpt-assistant': 'Assistant' };
      if (!canWrite()) return;
      var exists = S.files.models;
      var list = (S.models && S.models.models) || [];
      // Which provider the current assignment uses.
      var KEYNAME = { openai: 'OpenAI', anthropic: 'Anthropic', compat: 'Compatible endpoint' };
      var apiModel = list.filter(function (m) { return m.id === 'api-worker'; })[0];
      var way = !apiModel ? 'siwc' : apiModel.provider === 'anthropic' ? 'anthropic' : /^https:\/\/api\.openai\.com\//.test(apiModel.endpoint || '') ? 'openai' : 'compat';

      // Stored keys. Their content is never shown: they can only be replaced or deleted.
      if ((S.keys || []).length) {
        d.appendChild(el('h3', { text: 'API keys' }));
        S.keys.forEach(function (k) {
          var inp = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: 'New key', 'aria-label': (KEYNAME[k.name] || k.name) + ' API key' });
          var put = el('button', { type: 'button', cls: 'btn ghost', text: k.registered ? 'Replace' : 'Save' });
          put.addEventListener('click', function () { if (!inp.value.trim()) return; put.disabled = true; post('models', 'api/setup/key', { name: k.name, key: inp.value }); });
          var row = el('div', { cls: 'keyrow' }, [el('b', { text: KEYNAME[k.name] || k.name }), el('span', { cls: 'st', text: k.registered ? 'Saved' : 'Not set' }), inp, put]);
          if (k.registered) {
            var del = el('button', { type: 'button', cls: 'btn ghost', text: 'Delete' });
            del.addEventListener('click', function () { del.disabled = true; post('models', 'api/setup/key', { name: k.name, key: '' }); });
            row.appendChild(del);
          }
          inp.addEventListener('input', function () { dirty = true; });
          d.appendChild(row);
        });
      }

      d.appendChild(el('h3', { text: 'Provider' }));
      var form = el('form');
      var radios = {};
      [['siwc', 'OpenAI subscription (Sign in with ChatGPT)', 'Uses your ChatGPT plan. Log in from a terminal.'],
       ['openai', 'OpenAI API key', 'api.openai.com'],
       ['anthropic', 'Anthropic API key', 'api.anthropic.com'],
       ['compat', 'OpenAI-compatible endpoint (DeepSeek, …)', 'Any chat/completions endpoint, with its own API key']].forEach(function (w) {
        var r = el('input', { type: 'radio', name: 'way', value: w[0], checked: w[0] === way });
        radios[w[0]] = r;
        form.appendChild(el('label', { cls: 'pick' }, [r, el('span', {}, [el('b', { text: w[1] }), el('span', { cls: 'mono', text: w[2] })])]));
      });
      var body = el('div');
      form.appendChild(body);
      var rep = null;
      if (exists) {
        rep = el('input', { type: 'checkbox', name: 'replace' });
        form.appendChild(el('label', { cls: 'confirm' }, [rep, el('span', { text: 'Replace the current models.toml (a backup is kept).' })]));
      }
      var go = el('button', { type: 'submit', cls: 'btn', text: 'Save', disabled: !!exists });
      if (rep) rep.addEventListener('change', function () { go.disabled = !rep.checked; });
      form.appendChild(el('div', { cls: 'actions' }, [go]));
      var cur = {};
      list.forEach(function (m) { cur[m.id] = m; });
      var fields = {};
      function text(name, label, value, ph) {
        var i = el('input', { type: 'text', name: name, autocomplete: 'off', spellcheck: 'false', placeholder: ph || '' });
        i.value = value || '';
        fields[name] = i;
        return el('label', { cls: 'field' }, [label, i]);
      }
      function fill() {
        body.textContent = '';
        fields = {};
        var w = form.querySelector('input[name="way"]:checked').value;
        if (w === 'siwc') {
          body.appendChild(el('div', { cls: 'row2' }, S.modelTemplate.map(function (m) {
            var c = cur[m.id];
            var l = text(m.id, (ROLE[m.id] || m.id) + ' model', (c && c.provider === 'openai_siwc' ? c.api_model : '') || m.api_model);
            fields[m.id].dataset.base = m.api_model;
            return l;
          })));
        } else {
          var mine = w === way;
          var preset = w === 'anthropic' ? ['claude-opus-5-5', 'claude-sonnet-5-5'] : ['', ''];
          var eg = w === 'compat' ? ['e.g. deepseek-chat', 'e.g. deepseek-reasoner'] : ['model name', 'model name'];
          body.appendChild(el('p', { cls: 'lead', text: 'The verifier must be a different model from the worker.' }));
          body.appendChild(el('div', { cls: 'row2' }, [
            text('worker_model', 'Planner / worker model', (mine && cur['api-worker'].api_model) || preset[0], eg[0]),
            text('verifier_model', 'Verifier model', (mine && cur['api-verifier'] && cur['api-verifier'].api_model) || preset[1], eg[1])
          ]));
          if (w === 'compat') body.appendChild(text('endpoint', 'Endpoint URL (https, up to chat/completions)', (mine && cur['api-worker'].endpoint) || '', 'e.g. https://api.deepseek.com/chat/completions'));
          var registered = (S.keys || []).some(function (k) { return k.name === w && k.registered; });
          var key = el('input', { type: 'password', name: 'key', autocomplete: 'off', spellcheck: 'false', placeholder: registered ? 'Saved (enter to replace)' : 'API key' });
          fields.key = key;
          body.appendChild(el('label', { cls: 'field' }, ['API key', key]));
        }
      }
      Object.keys(radios).forEach(function (k) { radios[k].addEventListener('change', fill); });
      fill();
      watch(form);
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var w = form.querySelector('input[name="way"]:checked').value;
        var req = { replace: !!(rep && rep.checked) };
        if (w === 'siwc') {
          var names = {};
          Object.keys(fields).forEach(function (id) { var v = fields[id].value.trim(); if (v && v !== fields[id].dataset.base) names[id] = v; });
          req.api_models = names;
        } else {
          req.mode = 'api'; req.provider = w;
          req.worker_model = fields.worker_model.value; req.verifier_model = fields.verifier_model.value;
          if (fields.endpoint) req.endpoint = fields.endpoint.value;
          if (fields.key.value.trim()) req.key = fields.key.value;
        }
        go.disabled = true;
        post('models', 'api/setup/models', req);
      });
      d.appendChild(form);
    }
  };

  load();
  // So the page moves on after a command is typed in a terminal, without pressing anything.
  setInterval(function () { if (!document.hidden) load(); }, 5000);
})();
