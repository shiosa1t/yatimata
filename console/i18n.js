// Language switch for the console. The pages are written in English; when the language in global settings
// is Japanese (`[console] lang = "ja"`, delivered as <html lang="ja">), this script rewrites visible text,
// placeholders, titles and labels as they appear. Text that comes from records, devices or error details is
// left as it is.
(function () {
  'use strict';
  if (document.documentElement.lang !== 'ja') return;

  var EXACT = {
    // common
    'Dashboard': 'ダッシュボード', 'Settings': '設定', 'Monitor': 'モニター', 'Assistant': 'アシスタント', 'Ask': '聞く',
    'Ask the assistant': 'アシスタントに聞く', 'Send': '送信', 'Save': '保存', 'Cancel': 'やめる', 'Delete': '削除', 'Rename': '名前を変える',
    'Start': '起動', 'Stop': '停止', 'Open': '開く', 'Open run': '実行画面を開く', 'Refresh': '更新', 'Copy': 'コピー', 'Copied': '済み',
    'Create': '作る', 'Created': '作成済み', 'Replace': '入れ替える', 'Global': '全体', 'Demo': 'お試し', 'Main': '本体',
    'Cannot reach the console server.': '画面のサーバに届きません。', 'Cannot reach the console server': '画面のサーバに届きません',
    'Request failed': '頼めませんでした', 'Reload the page': 'ページを開き直してください', 'The console was restarted. Reload the page': '画面のサーバが起動し直されました。ページを開き直してください', 'No such project': 'そのプロジェクトはありません',
    'The assistant is unavailable right now.': 'アシスタントはいま使えません。',
    // run screen
    'Not running. Showing the last records read.': '動いていません。表示は最後に読めた記録です。',
    'Blocked': '止めた', 'Manual': '手作業', 'Failed': '失敗', 'Running': '実行中', 'Stopped': '停止', 'Done': '完了', 'All': '全体',
    'No run': '実行なし', 'None yet': 'まだありません', 'Input sent to the target': '対象への入力あり',
    'Explore': '探索', 'Verify': '検証', 'Plan': '計画', 'Job': '仕事', 'Recent jobs': '最近の仕事', 'No jobs yet': 'まだ仕事がありません',
    'Planner': '計画役', 'Worker': '作業役', 'Verifier': '検証役', 'Device time': '機材の時間', 'Usage': '使用量', 'tokens': 'トークン',
    'Stop all': 'すべて停止', 'Stopping': '停止中', 'Stop requested.': '停止を依頼しました。',
    'Close assistant': 'アシスタントを閉じる', 'Clear filter': '絞り込みを解除', 'Project settings': 'プロジェクトの設定',
    'The most this project is allowed to do': 'このプロジェクトでやってよいことの上限',
    'Verified': '確定', 'Review': '要確認', 'Candidate': '候補', 'Duplicate': '重複', 'Rejected': '棄却', 'Goal reached': '目標達成',
    'Wi-Fi adapter': 'Wi-Fi アダプタ', 'Lab port': '実験室の口', 'Device': '機材', 'Record analysis': '記録の解析',
    'Target': '検査対象', 'Target (simulated)': '検査対象(模擬)', 'Not yet': '準備中', 'Receive range': '受信してよい範囲',
    'Target AP': '検査用 AP', 'Target station': '検査対象の端末', 'Lab target': '実験室の対象', 'Target BLE device': '検査対象の BLE 機器',
    'simulated': '模擬', 'simulated · rx only': '模擬 · 受信のみ', 'Cellular': 'セルラー',
    // dashboard
    'Projects': 'プロジェクト', 'Verified findings': '確定した発見', 'Awaiting review': '人の確認待ち', 'Idle': '待機中', 'Off': '起動していない',
    'Project name': 'プロジェクトの名前', 'Starting…': '起動しています…', 'Stopping…': '止めています…', 'Starting run…': '実行を始めています…',
    'Stop the run too?': '実行ごと止める', 'Press again to stop': 'もう一度押すと止まる', 'Stop it first.': '先に止めてください。',
    'Not running. Press Start, or run:': '動いていません。「起動」を押すか、端末で:', 'Not running. Run:': '動いていません。端末で:',
    'Set the scope in Settings first.': '先に「設定」で許可範囲を書いてください。', 'To set it up first:': '先に設定するには:',
    'Start run': '実行を始める', 'Goal of the run, in one line': '調べたいこと(目的)を 1 行で', 'No runs yet.': 'まだ実行がありません。',
    'No runs yet. Start one with:': 'まだ実行がありません。端末で始めます:',
    'Started': '開始', 'Goal': '目的', 'Status': '状態', 'Elapsed': '経過', 'Calls': '実行', 'Findings': '発見',
    'Read-only. To manage projects from this screen, set [console] setup_writes = true in config/harness.toml and restart.': '読み取りだけです。この画面からプロジェクトを扱うには、config/harness.toml の [console] setup_writes = true にして起動し直します。',
    'Cannot reach the console server. Showing the last data read.': '画面のサーバに届きません。表示は最後に読めた内容です。',
    'Set up a project with the assistant': 'アシスタントとプロジェクトを作る', '+ New project': '+ プロジェクトを作る', 'New project': 'プロジェクトを作る',
    'Name': '名前', 'Use the default settings (global devices and models)': '既定の設定で作る(全体の機材とモデルを使う)',
    'Live view of what the devices receive': '機材が受信している電波を見る', 'Devices, models and monitor (shared by all projects)': '機材・モデル・モニター(全プロジェクト共通)',
    'Totals': '全体', 'Lab router': '研究室のルータ',
    // assistant card
    'Wi-Fi AP': 'Wi-Fi の AP', 'Station': '端末', 'Channels': 'チャンネル', 'Open the Dashboard to create it': 'ダッシュボードで作成します',
    'I am authorized to test everything listed.': 'ここに書いたものは、自分が検査する権限を持つものだけです。', 'Create project': 'プロジェクトを作る',
    'Could not create': '作れませんでした', 'Created. Press Start on the project to run it.': '作りました。プロジェクトの「起動」を押すと動きます。',
    // monitor
    'Spectrum': 'スペクトラム', 'Wi-Fi APs': 'Wi-Fi の AP', 'BLE advertisers': 'BLE の広告', 'Receivers': '受信の状態',
    'Spectrum · HackRF One': 'スペクトラム · HackRF One', 'Wi-Fi · adapter': 'Wi-Fi · アダプタ', 'BLE · HackRF One': 'BLE · HackRF One',
    'Receiving': '受信中', 'Waiting': '休んでいる', 'Error': '受信できていない',
    'The monitor service is not running. Start it with scripts/up.sh.': 'モニターのサービスが動いていません。scripts/up.sh で起動します。',
    'No Wi-Fi adapter or HackRF One is registered in Settings.': '設定に Wi-Fi アダプタも HackRF One も登録されていません。',
    'No ranges set. Set them in Settings → Monitor.': '受ける範囲が未設定です。設定 → モニター で書きます。',
    'No beacons yet.': 'まだビーコンを受けていません。', 'No advertisements yet.': 'まだ広告を読めていません。', 'No sweep yet.': 'まだ掃引を受けていません。',
    'Signal': '強さ', 'Security': '暗号', 'Beacons': 'ビーコン', 'Seen': '最後', 'Mine': '自分の AP', 'Name / address': '名前とアドレス',
    'Type': '種類', 'Power': '強さ', 'Packets': '広告', '(no name)': '(名前なし)', '(hidden)': '(名前なし)', 'None': 'なし', 'now': 'いま',
    'starting': '始めている', 'device in use by a project': '機材を検査(プロジェクト)が使っている', 'simulated device': '模擬の機材',
    // settings
    'Devices': '機材', 'Models': 'モデル', 'Scope': '許可範囲', 'General': '全般', 'Base': '土台', 'First run': '最初の実行',
    'Set': '済み', 'To do': 'まだ', 'Check': '要確認', 'Config:': '設定の置き場所:', 'global settings': '全体設定', 'Open global settings': '全体設定を開く',
    'Read-only. To edit here, set': '読み取りだけです。ここで書くには、', 'in config/harness.toml and restart, or run': 'を config/harness.toml に書いて起動し直すか、端末で',
    'and open the URL it prints.': 'を起動して、出た URL を開きます。', '· Devices and models:': ' · 機材とモデル:',
    'In a terminal': '端末で打つ', 'The scope is read once at start. Restart the project after changing it.': '許可範囲は起動時に一度だけ読みます。書き直したら、プロジェクトを起動し直します。',
    'Could not save': '書けませんでした', 'Connected devices': 'つながっている機材',
    'No Wi-Fi adapter or HackRF One found. Plug one in and press Refresh.': 'Wi-Fi アダプタも HackRF One も見つかりません。挿してから「更新」を押してください。',
    'Monitor mode, receive only': 'モニターモードで受信だけに使います', 'Receive only': '受信だけに使います', 'unknown driver': 'ドライバ不明',
    'Target Wi-Fi BSSIDs (one per line)': '検査してよい Wi-Fi の BSSID(1 行に 1 つ)', 'Target station MACs (one per line)': '検査してよい端末の MAC(1 行に 1 つ)',
    'Wi-Fi band': 'Wi-Fi の帯域', 'SDR receive ranges (MHz, one per line)': 'SDR で受信してよい周波数の範囲(MHz、1 行に 1 つ)',
    'I am authorized to test everything listed above.': '上に書いたのは、自分が検査する権限を持つ機材と帯域だけです。',
    'Wi-Fi channels': 'Wi-Fi のチャンネル', 'My APs (BSSID, one per line)': '自分の AP(BSSID、1 行に 1 つ)', 'List nearby APs': '周辺の AP も一覧に出す',
    'BSSID, name and signal of every AP heard on these channels': 'このチャンネルで聞こえた AP の BSSID・名前・強さを出します',
    'Decode BLE advertising': 'BLE の広告を読む', 'Address, name and power on 2402 / 2426 / 2480 MHz, when inside the ranges': '2402 / 2426 / 2480 MHz のアドレス・名前・強さ(範囲に入っているチャンネルだけ)',
    'I am allowed to receive on these channels and frequencies.': 'このチャンネルと周波数は、自分が受信してよいものです。',
    'Compatible endpoint': '互換の接続先', 'API keys': 'API の鍵', 'New key': '新しい鍵', 'API key': 'API の鍵', 'Saved': '登録済み', 'Not set': '未登録',
    'Provider': 'つなぎ方', 'OpenAI subscription (Sign in with ChatGPT)': 'OpenAI のサブスクリプション(Sign in with ChatGPT)',
    'Uses your ChatGPT plan. Log in from a terminal.': 'ChatGPT プランの利用枠で呼びます。端末でのログインが要ります。',
    'OpenAI API key': 'OpenAI の API の鍵', 'Anthropic API key': 'Anthropic の API の鍵',
    'OpenAI-compatible endpoint (DeepSeek, …)': 'ほかの OpenAI 互換の接続先(DeepSeek など)', 'Any chat/completions endpoint, with its own API key': 'chat/completions の形式で話す接続先に、その接続先の鍵でつなぎます',
    'Replace the current models.toml (a backup is kept).': 'いまの models.toml を置き換える(前の中身は控えに残します)。',
    'The verifier must be a different model from the worker.': '検証役には、作業役と別のモデルを割り当てます。',
    'Planner / worker model': '計画役・作業役のモデル名', 'Verifier model': '検証役のモデル名', 'Planner model': '計画役のモデル名', 'Worker model': '作業役のモデル名',
    'Assistant model': 'アシスタントのモデル名', 'Endpoint URL (https, up to chat/completions)': '接続先の URL(https、chat/completions まで)',
    'Saved (enter to replace)': '登録済み(入れ替えるときだけ入れる)', 'model name': 'モデル名', 'Language': '言語', 'Sections': '項目',
    'receive only': '受信と読み取りのみ', 'analysis of records only': '記録の解析のみ', 'up to transmit': '送信まで',
    'up to input to targets': '対象への入力まで', 'up to persistent writes': '書き込みまで'
  };

  // Text assembled from parts. First match wins; $1… are the captured groups (translated again if they are in EXACT).
  var RULES = [
    [/^Scope: (.+)$/, '許可範囲: $1'],
    [/^Calls (\d+)(?: · Jobs (\d+) \/ (\d+))?$/, function (m) { return '実行 ' + m[1] + (m[2] ? ' · 仕事 ' + m[2] + ' / ' + m[3] : ''); }],
    [/^· Jobs (\d+) \/ (\d+)$/, ' · 仕事 $1 / $2'],
    [/^Findings (\d+)$/, '発見 $1'],
    [/^Running jobs (\d+)$/, 'いま動いている仕事 $1'],
    [/^Passed (\d+) · Blocked (\d+) · Failed (\d+) · Manual (\d+)$/, '実行 $1 · 止めた $2 · 失敗 $3 · 手作業 $4'],
    [/^■ (\d+) calls · 1 col = (\d+) min$/, '■ $1 件 · 1 列 $2 分'],
    [/^View: (.+)$/, '画面: $1'],
    [/^Could not stop: (.+)$/, '停止できませんでした: $1'],
    [/^Targets (\d+) · Interfaces (\d+) · Runs (\d+) · Verified (\d+)$/, '検査対象 $1 · 口 $2 · 実行 $3 · 確定 $4'],
    [/^(\d+) more \(showing the latest (\d+)\)$/, 'ほかに $1 件(新しい順に $2 件)'],
    [/^(Verified|Review|Candidate|Duplicate|Rejected) (\d+)$/, '$1 $2'],
    [/^Delete (.+)\? It moves to projects\/\.trash\.$/, '$1 を削除しますか? projects/.trash に移します。'],
    [/^Same as: (.+)$/, '端末の $1 と同じ'],
    [/^Scope and start for (.+)$/, '$1 の設定(許可範囲と起動)'],
    [/^Goal for a new run in (.+)$/, '$1 で始める実行の目的'],
    [/^Rename (.+)$/, '$1 の名前を変える'],
    [/^Delete (.+)$/, '$1 を削除'],
    [/^(\d+) s ago$/, '$1 秒前'], [/^(\d+) min ago$/, '$1 分前'],
    [/^(.*) · (\d+) s ago$/, '$1 · $2 秒前'], [/^(.*) · now$/, '$1 · いま'],
    [/^(\d+) · (\d+) packets$/, '$1 台 · 読めた広告 $2 個'],
    [/^Filled (\d+) fields?\. Review and press Save\.$/, '$1 か所に入れました。確認して「保存」を押してください。'],
    [/^Created, but the scope was not saved: (.+)$/, '作りましたが、許可範囲は保存できませんでした: $1'],
    [/^Saved (\S+)\.(?: Previous version kept as (\S+)\.)?$/, function (m) { return m[1] + ' を書きました。' + (m[2] ? ' 前の中身は ' + m[2] + ' に残しました。' : ''); }],
    [/^Wi-Fi adapter (\S+)$/, 'Wi-Fi アダプタ $1'],
    [/^Unavailable: (.+)$/, '選べません: $1'],
    [/^Kept as is: (.+)$/, 'そのまま残すもの: $1'],
    [/^Effect ceiling: (\S+)(.*)$/, '副作用の上限: $1$2'],
    [/^(Planner|Worker|Verifier|Assistant) model$/, '$1のモデル名'],
    [/^(.+) API key$/, '$1 の API の鍵'],
    [/^Current: Japanese$/, '現在: 日本語'], [/^Current: (.+)$/, '現在: $1'],
    [/^Wi-Fi channels: (.+)$/, 'Wi-Fi のチャンネル: $1'],
    [/^SDR ranges: (.+)$/, 'SDR の範囲: $1'],
    [/^Nearby APs: (listed|hidden) · BLE advertising: (decoded|off)$/, function (m) { return '周辺の AP: ' + (m[1] === 'listed' ? '一覧に出す' : '出さない') + ' · BLE の広告: ' + (m[2] === 'decoded' ? '読む' : '読まない'); }],
    [/^Property {1,2}(.+)$/, '要件 $1'], [/^Reproduced {1,2}(.+)$/, '再現 $1'], [/^Checked {1,2}(.+)$/, '確認 $1'],
    [/^Reason {1,2}(.+)$/, '理由 $1'], [/^Duplicate of {1,2}(.+)$/, '重複元 $1'],
    [/^(.+) · rx only$/, '$1 · 受信のみ'], [/^(.+) · monitor$/, '$1 · モニター']
  ];

  function tr(text) {
    var core = text.trim();
    if (!core || /[぀-ヿ一-鿿]/.test(core)) return null;
    var out = null;
    if (Object.prototype.hasOwnProperty.call(EXACT, core)) out = EXACT[core];
    else {
      for (var i = 0; i < RULES.length; i++) {
        var m = RULES[i][0].exec(core);
        if (!m) continue;
        out = typeof RULES[i][1] === 'function' ? RULES[i][1](m) : RULES[i][1].replace(/\$(\d)/g, function (_, n) {
          var g = m[Number(n)] || '';
          return Object.prototype.hasOwnProperty.call(EXACT, g) ? EXACT[g] : g;
        });
        break;
      }
    }
    if (out == null) return null;
    // Keep the surrounding spaces of the original text node.
    return text.replace(core, function () { return out; });
  }

  var ATTRS = ['placeholder', 'title', 'aria-label'];
  function visit(node) {
    if (node.nodeType === 3) {
      var p = node.parentNode;
      // Text typed by people, records and code samples stay as they are.
      if (!p || /^(SCRIPT|STYLE|CODE|TEXTAREA)$/.test(p.nodeName) || (p.closest && p.closest('[data-raw], .amsg, .goal, .finding .title, .evidence, .id, td.name'))) return;
      var t = tr(node.nodeValue);
      if (t != null && t !== node.nodeValue) node.nodeValue = t;
      return;
    }
    if (node.nodeType !== 1 || /^(SCRIPT|STYLE)$/.test(node.nodeName)) return;
    ATTRS.forEach(function (a) {
      var v = node.getAttribute(a);
      if (v) { var t = tr(v); if (t != null && t !== v) node.setAttribute(a, t); }
    });
    for (var c = node.firstChild; c; c = c.nextSibling) visit(c);
  }

  function start() {
    visit(document.body);
    if (document.title) { var t = tr(document.title.replace(/^Yatimata /, '')); if (t) document.title = 'Yatimata ' + t; }
    new MutationObserver(function (list) {
      list.forEach(function (m) {
        if (m.type === 'characterData') visit(m.target);
        else if (m.type === 'attributes') visit(m.target);
        else Array.prototype.forEach.call(m.addedNodes, visit);
      });
    }).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  }
  if (document.body) start(); else document.addEventListener('DOMContentLoaded', start);
})();
