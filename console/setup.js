// Yatimata はじめに。
// 状態は /api/setup/state から読む。書き込みは、`yatimata setup` が端末に出した合言葉(URL の # 以降)を
// 持っているときだけできる。root の権限が要るもの(核の起動、モデルの認証)は実行せず、打つコマンドを見せる。
(function () {
  'use strict';
  var TOKEN = document.querySelector('meta[name="yatimata-token"]').content;
  var $ = function (id) { return document.getElementById(id); };

  // 合言葉は URL に残さない。このタブの間だけ覚えておく。
  var KEY = '';
  try {
    var m = /(?:^#|&)k=([A-Za-z0-9_-]+)/.exec(location.hash);
    if (m) { sessionStorage.setItem('yatimata-setup-key', m[1]); history.replaceState(null, '', location.pathname); }
    KEY = sessionStorage.getItem('yatimata-setup-key') || '';
  } catch (e) { /* 覚えておけなくても、読み取りはできる */ }

  var S = null;          // 最後に読めた状態
  var current = null;    // 開いている手順の id
  var dirty = false;     // 入力の途中か(途中なら描き直さない)
  var message = null;    // 直前の書き込みの結果 {step, text, err}

  var LEAD = {
    base: '実行ファイルと、核を動かすのに要る道具です。',
    devices: 'この機械につながっている機材から、Yatimata に使わせるものを選びます。探すだけで、機材へは何も送りません。',
    scope: '受信してよい相手と範囲を書きます。ここに無いものは、モデルが何を言っても核が通しません。Wi-Fi アダプタを使うなら BSSID とチャンネル、HackRF One を使うなら周波数の範囲が要ります。片方だけでも始められます。',
    models: '計画役・作業役・検証役に使うモデルを決めます。認証情報は設定ファイルに書きません。',
    start: '核・Model Gateway・ウォッチドッグを起動します。root の権限が要るので、端末で打ちます。',
    run: '目的を書いて実行を始めます。進み具合は実行画面で見られます。'
  };
  var STATE = { ok: '済み', todo: 'まだ', warn: '要確認' };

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

  function canWrite() { return !!(S && S.writable && KEY); }

  function load() {
    return fetch('api/setup/state', { cache: 'no-store' }).then(function (r) { return r.json(); }).then(function (j) {
      S = j;
      if (!current) {
        var first = S.steps.filter(function (s) { return s.state !== 'ok'; })[0];
        current = (first || S.steps[S.steps.length - 1]).id;
      }
      render();
    }).catch(function () {
      $('mode').textContent = '画面のサーバに届きません。yatimata setup(または yatimata console)が動いているか確かめてください。';
    });
  }

  function render() {
    var mode = $('mode');
    mode.textContent = '';
    if (canWrite()) {
      mode.appendChild(document.createTextNode('設定の置き場所: '));
      mode.appendChild(el('code', { cls: 'mono', text: S.configDir }));
      mode.appendChild(document.createTextNode(' 置き換える前の中身は、同じ場所に .bak-… として残します。'));
    } else {
      mode.appendChild(document.createTextNode('いまは読み取りだけです。画面から設定を書くには、この機械の端末で '));
      mode.appendChild(el('code', { cls: 'mono', text: 'bin/yatimata setup' }));
      mode.appendChild(document.createTextNode(' を起動し、そこに出た URL を開きます。'));
    }
    if (S.passiveOnly) mode.appendChild(el('span', { cls: 'rxonly', text: '受信専用のビルドです。Wi-Fi アダプタと HackRF One で受信するだけで、電波もパケットも送りません。' }));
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
    // 入力の途中で描き直すと、書きかけが消える。
    if (dirty && d.dataset.step === current) return;
    detail(d, S.steps.filter(function (s) { return s.id === current; })[0]);
  }

  function cmdRow(text) {
    var code = el('code', { text: text });
    var btn = el('button', { type: 'button', text: 'コピー' });
    btn.addEventListener('click', function () {
      var done = function () { btn.textContent = '済み'; setTimeout(function () { btn.textContent = 'コピー'; }, 1200); };
      if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, function () {});
      else { var r = document.createRange(); r.selectNodeContents(code); var sel = getSelection(); sel.removeAllRanges(); sel.addRange(r); }
    });
    return el('div', { cls: 'cmd' }, [code, btn]);
  }

  function detail(d, s) {
    d.textContent = '';
    d.dataset.step = s.id;
    d.appendChild(el('h2', { text: s.title }));
    d.appendChild(el('p', { cls: 'lead', text: LEAD[s.id] || '' }));
    d.appendChild(el('ul', { cls: 'facts' }, s.lines.map(function (l) { return el('li', { text: l }); })));
    if (FORMS[s.id]) FORMS[s.id](d);
    if (s.cmds.length) {
      d.appendChild(el('h3', { text: s.id === 'run' ? '端末で打つ' : s.state === 'ok' ? '端末で打つ(済み)' : '端末で打つ' }));
      s.cmds.forEach(function (c) { d.appendChild(cmdRow(c)); });
    }
    if (s.id === 'start' && s.state !== 'ok') {
      d.appendChild(el('p', { cls: 'lead', text: '核は許可範囲を起動時に一度だけ読みます。設定を書き直したあとは scripts/down.sh で止めてから、もう一度起動します。' }));
    }
    var again = el('button', { type: 'button', cls: 'btn ghost', text: '確かめ直す' });
    again.addEventListener('click', function () { dirty = false; load(); });
    var row = el('div', { cls: 'actions' }, [again]);
    if (s.id === 'run') row.appendChild(el('a', { cls: 'btn', href: './', text: '実行画面を開く' }));
    if (message && message.step === s.id) row.appendChild(el('span', { cls: 'result' + (message.err ? ' err' : ''), text: message.text }));
    d.appendChild(row);
  }

  function post(step, path, body) {
    return fetch(path, { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'X-Yatimata-Token': TOKEN, 'X-Yatimata-Setup': KEY }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (x) {
        if (!x.ok) { message = { step: step, err: true, text: x.j.error || '書けませんでした' }; }
        else {
          var t = x.j.written + ' を書きました。';
          if (x.j.backup) t += ' 前の中身は ' + x.j.backup + ' に残しました。';
          if (x.j.created && x.j.created.length) t += ' あわせて作ったもの: ' + x.j.created.join('、') + '。';
          message = { step: step, err: false, text: t };
          dirty = false;
        }
        return load().then(function () { if (!x.ok) { var d = $('detail'); var old = d.querySelector('.result'); if (old) old.remove(); d.querySelector('.actions').appendChild(el('span', { cls: 'result err', text: message.text })); } });
      })
      .catch(function () { message = { step: step, err: true, text: '画面のサーバに届きません' }; });
  }

  function watch(form) { form.addEventListener('input', function () { dirty = true; }); }
  function lines(text) { return text.split(/[\n,、]+/).map(function (x) { return x.trim(); }).filter(Boolean); }
  function readOnlyNote(d) { d.appendChild(el('p', { cls: 'lead', text: 'ここから先の入力は、bin/yatimata setup で開いたときに出ます。手で書くなら config.example/ をひな形にします。' })); }

  var FORMS = {
    devices: function (d) {
      var det = S.detected;
      d.appendChild(el('h3', { text: 'つながっている機材' }));
      if (!det.wifi.length && !det.hackrf.length) {
        d.appendChild(el('p', { cls: 'lead', text: 'Wi-Fi アダプタも HackRF One も見つかりません。挿してから「確かめ直す」を押してください。' }));
      }
      (det.wifiStuck || []).forEach(function (w) {
        d.appendChild(el('p', { cls: 'lead', text: 'USB には Wi-Fi アダプタ(' + w.driver + ')が見えていますが、インタフェースができていません。ドライバが初期化に失敗しています。挿し直すか、ハブを介さず本体の口につないでから「確かめ直す」を押してください。' }));
      });
      var form = el('form');
      var have = function (kind, key, val) { return S.devices.some(function (x) { return x.kind === kind && x[key] === val; }); };
      det.wifi.forEach(function (w) {
        var box = el('input', { type: 'checkbox', name: 'wifi', value: w.iface, disabled: !!w.busy || !canWrite(), checked: !w.busy && have('wifi_monitor', 'iface', w.iface) });
        form.appendChild(el('label', { cls: 'pick' + (w.busy ? ' off' : '') }, [box, el('span', {}, [
          el('b', { text: 'Wi-Fi アダプタ ' + w.iface }),
          el('span', { cls: 'mono', text: (w.driver || 'ドライバ不明') + '  ' + w.mac }),
          el('span', { cls: 'mono', text: w.busy ? '選べません: ' + w.busy : 'モニターモードで受信だけに使います' })
        ])]));
      });
      det.hackrf.forEach(function (h) {
        var box = el('input', { type: 'checkbox', name: 'hackrf', value: h.serial, disabled: !canWrite(), checked: have('hackrf', 'serial', h.serial) });
        form.appendChild(el('label', { cls: 'pick' }, [box, el('span', {}, [
          el('b', { text: 'HackRF One' }),
          el('span', { cls: 'mono', text: h.serial }),
          el('span', { cls: 'mono', text: '受信だけに使います' })
        ])]));
      });
      var others = S.devices.filter(function (x) { return x.kind !== 'wifi_monitor' && x.kind !== 'hackrf'; });
      if (others.length) form.appendChild(el('p', { cls: 'lead', text: 'ほかの種類の機材(' + others.map(function (x) { return x.id; }).join('、') + ')は、そのまま残します。' }));
      d.appendChild(form);
      if (!canWrite()) return readOnlyNote(d);
      watch(form);
      var go = el('button', { type: 'submit', cls: 'btn', text: 'devices.toml に書く' });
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
        el('label', { cls: 'field' }, ['検査してよい Wi-Fi の BSSID(1 行に 1 つ)', bssid]),
        el('label', { cls: 'field' }, ['検査してよい端末の MAC(1 行に 1 つ)', mac])
      ]));
      form.appendChild(el('div', { cls: 'row2' }, [
        el('label', { cls: 'field' }, ['Wi-Fi の帯域', band]),
        el('label', { cls: 'field' }, ['受信してよいチャンネル', ch])
      ]));
      form.appendChild(el('label', { cls: 'field' }, ['SDR で受信してよい周波数の範囲(MHz、1 行に 1 つ)', sdr]));
      var eff = typeof sc.max_effect === 'string' ? sc.max_effect : 'passive';
      var mSurvey = el('input', { type: 'checkbox', name: 'm_survey', disabled: ro, checked: sc.monitor_wifi_survey === true });
      var mBle = el('input', { type: 'checkbox', name: 'm_ble', disabled: ro, checked: sc.monitor_ble_adv === true });
      form.appendChild(el('h3', { text: 'モニターで見せるもの' }));
      form.appendChild(el('p', { cls: 'lead', text: 'モニターは、受信した電波を画面で見続ける機能です。スペクトラムと、上に書いた BSSID のビーコンはいつでも出ます。下の 2 つは、対象ではない周りの機器の識別子と名前が画面に出るので、許すときだけ入れます。どちらも受信だけで、中身は保存しません。' }));
      form.appendChild(el('label', { cls: 'pick' }, [mSurvey, el('span', {}, [el('b', { text: '周辺の AP も一覧に出す' }), el('span', { cls: 'mono', text: '上のチャンネルで聞こえたビーコンから、BSSID・名前・強さを出します' })])]));
      form.appendChild(el('label', { cls: 'pick' }, [mBle, el('span', {}, [el('b', { text: 'BLE の広告を読む' }), el('span', { cls: 'mono', text: 'HackRF One で 2402 / 2426 / 2480 MHz を受け、アドレス・名前・強さを出します(上の周波数の範囲に入っているチャンネルだけ)' })])]));
      var effNote = S.passiveOnly ? '副作用の上限は passive(受信専用)で書きます。このビルドに、受信より強い操作は入っていません。' : '副作用の上限は ' + eff + (eff === 'passive' ? '(受信専用)' : '') + ' です。この画面からは変えません。';
      form.appendChild(el('p', { cls: 'lead', text: effNote + (arr(sc.lab).length ? ' 実験室の対象(' + arr(sc.lab).join('、') + ')や、要件・復旧手順・表示名はそのまま残します。' : '') }));
      d.appendChild(form);
      if (ro) return readOnlyNote(d);
      watch(form);
      // 確認は毎回、自分で入れてもらう。
      var okBox = el('input', { type: 'checkbox', name: 'authorized' });
      form.appendChild(el('label', { cls: 'confirm' }, [okBox, el('span', { text: '上に書いたのは、自分が検査する権限を持つ機材と帯域だけです。' })]));
      var go = el('button', { type: 'submit', cls: 'btn', text: 'scope.toml に書く', disabled: true });
      okBox.addEventListener('change', function () { go.disabled = !okBox.checked; });
      form.appendChild(el('div', { cls: 'actions' }, [go]));
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var bad = null;
        var ranges = sdr.value.split('\n').map(function (x) { return x.trim(); }).filter(Boolean).map(function (l) {
          var m = /^([0-9.]+)\s*[-–~〜]\s*([0-9.]+)$/.exec(l);
          if (!m) { bad = '周波数の範囲は「2400 - 2483.5」の形で書きます: ' + l; return null; }
          return [parseFloat(m[1]), parseFloat(m[2])];
        });
        var chans = lines(ch.value).map(function (c) { var n = parseInt(c, 10); if (!/^\d+$/.test(c)) bad = 'チャンネルは数で書きます: ' + c; return n; });
        if (bad) { message = { step: 'scope', err: true, text: bad }; var a = d.querySelector('.actions:last-child'); var old = a.querySelector('.result'); if (old) old.remove(); a.appendChild(el('span', { cls: 'result err', text: bad })); return; }
        go.disabled = true;
        post('scope', 'api/setup/scope', { bssid: lines(bssid.value), mac: lines(mac.value), band: band.value, channels: chans, sdr_rx_mhz: ranges, monitor_wifi_survey: mSurvey.checked, monitor_ble_adv: mBle.checked, authorized: okBox.checked });
      });
    },

    models: function (d) {
      var ROLE = { 'gpt-planner': '計画役', 'gpt-worker': '作業役', 'gpt-verifier': '検証役', 'gpt-assistant': '画面のアシスタント' };
      if (!canWrite()) return readOnlyNote(d);
      var exists = S.files.models;
      d.appendChild(el('h3', { text: 'Sign in with ChatGPT で始める' }));
      d.appendChild(el('p', { cls: 'lead', text: 'ChatGPT プランの利用枠でモデルを呼ぶ割り当てを書きます。検証役には、作業役と別の系統のモデルを割り当てます。API の鍵でつなぐ接続先(ほかの提供元)は、config.example/models.toml の例を見て手で書きます。' }));
      var form = el('form');
      var cur = {};
      ((S.models && S.models.models) || []).forEach(function (m) { cur[m.id] = m.api_model; });
      var inputs = {};
      var cells = S.modelTemplate.map(function (m) {
        var i = el('input', { type: 'text', name: m.id, autocomplete: 'off', spellcheck: 'false' });
        i.value = cur[m.id] || m.api_model;
        inputs[m.id] = { input: i, base: m.api_model };
        return el('label', { cls: 'field' }, [(ROLE[m.id] || m.id) + ' のモデル名', i]);
      });
      form.appendChild(el('div', { cls: 'row2' }, cells));
      var rep = null;
      if (exists) {
        rep = el('input', { type: 'checkbox', name: 'replace' });
        form.appendChild(el('label', { cls: 'confirm' }, [rep, el('span', { text: 'いまの models.toml を置き換える(前の中身は控えに残します)。' })]));
      }
      var go = el('button', { type: 'submit', cls: 'btn', text: 'models.toml に書く', disabled: !!exists });
      if (rep) rep.addEventListener('change', function () { go.disabled = !rep.checked; });
      form.appendChild(el('div', { cls: 'actions' }, [go]));
      watch(form);
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var names = {};
        Object.keys(inputs).forEach(function (id) { var v = inputs[id].input.value.trim(); if (v && v !== inputs[id].base) names[id] = v; });
        go.disabled = true;
        post('models', 'api/setup/models', { replace: !!(rep && rep.checked), api_models: names });
      });
      d.appendChild(form);
    }
  };

  load();
  // 端末でコマンドを打ったあと、画面を押さなくても進むように。
  setInterval(function () { if (!document.hidden) load(); }, 5000);
})();
