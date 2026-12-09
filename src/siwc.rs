//! Sign in with ChatGPT(ChatGPT プランの利用枠で Responses API を呼ぶための認証)。
//!
//! OpenAI が公開している、オープンソースかつローカルで動くアプリ向けの手順に従う。
//!   https://developers.openai.com/siwc/token-sharing-open-source
//!
//! - 公開クライアント(秘密鍵なし)の認可コードフロー + PKCE。初回は動的にクライアントを登録する。
//! - コールバックは `http://127.0.0.1:<port>/auth/callback` 固定。Pi のように画面のないホストでは、
//!   SSH のポート転送で手元のブラウザから届かせる。
//! - 認証情報は 1 つのファイルに 0600 で、原子的に書く。読むのは Model Gateway のプロセスだけ。
//!   記録・グラフ・モデルの入力・ログには出さない。
//! - アクセストークンは 1 時間、更新トークンは 30 日で、更新のたびに入れ替わる。
//!   入れ替えが競合しないよう、更新はファイルのロックで直列にする。

use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const ISSUER: &str = "https://auth.openai.com";
const AUTHORIZE_URL: &str = "https://auth.openai.com/api/accounts/authorize";
const TOKEN_URL: &str = "https://auth.openai.com/api/accounts/oauth/token";
const DISCOVERY_URL: &str = "https://auth.openai.com/.well-known/openid-configuration";
pub const RESOURCE: &str = "https://api.openai.com/v1";
pub const RESPONSES_URL: &str = "https://api.openai.com/v1/responses";
const MODELS_URL: &str = "https://api.openai.com/v1/models";
const SCOPES: &str = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
/// ChatGPT プランの利用に必要な権限。これが付与されていなければ推論には進まない。
pub const PLAN_SCOPE: &str = "chatgpt.tokens.use.direct";
const REGISTRATION_CLIENT: &str = "dynamic_agent_client";
/// 同意画面に出るアプリ名。全インストールで同じ名前を使う。
const APP_NAME: &str = "Yatimata";
const CALLBACK_PATH: &str = "/auth/callback";
pub const DEFAULT_PORT: u16 = 1455;
/// 期限のこれだけ前になったら更新する。
const REFRESH_MARGIN_S: i64 = 300;
const LOGIN_WAIT: Duration = Duration::from_secs(900);

/// 保存する認証情報。形は OpenAI の手順書の例に合わせている。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Cred {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub subject: String,
    pub client_id: String,
    pub ext_agent_host_id: String,
    #[serde(default)]
    pub id_token: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub token_type: String,
    #[serde(default)]
    pub expires_in: i64,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub saved_at: String,
    /// アクセストークンの期限(UNIX 秒)。
    #[serde(default)]
    pub expires_at: i64,
}

impl Cred {
    pub fn plan_enabled(&self) -> bool {
        self.scopes.iter().any(|s| s == PLAN_SCOPE)
    }
    pub fn signed_in(&self) -> bool {
        !self.refresh_token.is_empty() || (!self.access_token.is_empty() && self.expires_at > now_s())
    }
}

/// 認証情報から取れなかった理由。呼び出し側が、再試行してよいかを区別できるようにする。
#[derive(Debug)]
pub enum AuthError {
    /// ログインし直す必要がある(未ログイン、更新トークンの失効、権限の未付与)。
    Reauth(String),
    /// 一時的な障害。認証情報は保ったまま、あとで再試行する。
    Transient(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::Reauth(s) | AuthError::Transient(s) => f.write_str(s),
        }
    }
}

fn now_s() -> i64 {
    util::utc_ns() / 1_000_000_000
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("OS の乱数源が使える");
    b
}

fn random_b64(n: usize) -> String {
    URL_SAFE_NO_PAD.encode(random(n))
}

/// クエリの値を URL エンコードする(RFC 3986 の非予約文字以外をすべて)。
pub fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn urldecode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 3 <= b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&').filter(|p| !p.is_empty()).map(|p| p.split_once('=').map(|(k, v)| (urldecode(k), urldecode(v))).unwrap_or_else(|| (urldecode(p), String::new()))).collect()
}

fn uuid_v4() -> String {
    let mut b = random(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub fn http() -> ureq::Agent {
    // 許可した接続先から別のホストへ飛ばされないよう、リダイレクトは追わない。
    ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(20)).timeout(Duration::from_secs(60)).redirects(0).build()
}

// ---------- 保存 ----------

fn ensure_dir(path: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).ok();
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure_dir(path)?;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).with_context(|| format!("書けない: {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load(path: &Path) -> Result<Option<Cred>> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b).with_context(|| format!("認証情報のファイルが壊れている: {}", path.display()))?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("認証情報を読めない: {}: {e}", path.display())),
    }
}

pub fn save(path: &Path, c: &Cred) -> Result<()> {
    write_private(path, &serde_json::to_vec_pretty(c)?)
}

/// このホストの識別子。初回のログインの前に決めて、以後は同じ値を使う。
/// 利用者を識別する値ではなく、認証情報でもない。
fn host_id(cred_path: &Path) -> Result<String> {
    let p = cred_path.with_extension("host_id");
    if let Ok(s) = std::fs::read_to_string(&p) {
        let s = s.trim();
        if s.starts_with("urn:uuid:") {
            return Ok(s.to_string());
        }
    }
    let id = format!("urn:uuid:{}", uuid_v4());
    write_private(&p, id.as_bytes())?;
    Ok(id)
}

/// 更新が 2 つのプロセスで競合しないようにするロック。
struct FileLock(std::fs::File);

impl FileLock {
    fn acquire(cred_path: &Path) -> Result<FileLock> {
        ensure_dir(cred_path)?;
        let p = cred_path.with_extension("lock");
        let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&p)?;
        use std::os::fd::AsRawFd;
        // SAFETY: 開いているファイルの記述子に対する flock。
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            bail!("認証情報のロックを取れない");
        }
        Ok(FileLock(f))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: 同上。
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

// ---------- ID トークンの検証 ----------

fn jwt_parts(token: &str) -> Result<(Value, Value, Vec<u8>, String)> {
    let mut it = token.split('.');
    let (h, p, s) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""));
    if h.is_empty() || p.is_empty() || s.is_empty() || it.next().is_some() {
        bail!("ID トークンの形式が不正");
    }
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).map_err(|_| anyhow!("ID トークンのヘッダが読めない"))?)?;
    let payload: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).map_err(|_| anyhow!("ID トークンの中身が読めない"))?)?;
    let sig = URL_SAFE_NO_PAD.decode(s).map_err(|_| anyhow!("ID トークンの署名が読めない"))?;
    Ok((header, payload, sig, format!("{h}.{p}")))
}

/// 署名(RS256)と、発行者・宛先・期限・nonce を確かめる。検証済みの中身を返す。
pub fn verify_id_token(token: &str, jwks: &Value, client_id: &str, nonce: &str, now: i64) -> Result<Value> {
    let (header, payload, sig, signed) = jwt_parts(token)?;
    if header["alg"] != "RS256" {
        bail!("ID トークンの署名方式に対応していない: {}", header["alg"]);
    }
    let kid = header["kid"].as_str().unwrap_or("");
    let key = jwks["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|k| k["kty"] == "RSA" && (kid.is_empty() || k["kid"] == kid))
        .ok_or_else(|| anyhow!("ID トークンの署名鍵が、公開されている鍵の中にない"))?;
    let n = URL_SAFE_NO_PAD.decode(key["n"].as_str().unwrap_or("")).map_err(|_| anyhow!("公開鍵が読めない"))?;
    let e = URL_SAFE_NO_PAD.decode(key["e"].as_str().unwrap_or("")).map_err(|_| anyhow!("公開鍵が読めない"))?;
    ring::signature::RsaPublicKeyComponents { n: &n, e: &e }
        .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &sig)
        .map_err(|_| anyhow!("ID トークンの署名が一致しない"))?;
    if payload["iss"] != ISSUER {
        bail!("ID トークンの発行者が違う");
    }
    let aud_ok = match &payload["aud"] {
        Value::String(s) => s == client_id,
        Value::Array(a) => a.iter().any(|v| v == client_id),
        _ => false,
    };
    if !aud_ok {
        bail!("ID トークンの宛先が、このクライアントではない");
    }
    if payload["exp"].as_i64().unwrap_or(0) <= now {
        bail!("ID トークンの期限が切れている");
    }
    if payload["nonce"].as_str().unwrap_or("") != nonce {
        bail!("ID トークンの nonce が一致しない");
    }
    if payload["sub"].as_str().unwrap_or("").is_empty() {
        bail!("ID トークンに sub がない");
    }
    Ok(payload)
}

fn fetch_json(agent: &ureq::Agent, url: &str) -> Result<Value> {
    if !url.starts_with("https://auth.openai.com/") {
        bail!("想定外の接続先: {url}");
    }
    Ok(agent.get(url).call().map_err(|e| anyhow!("{url} を取得できない: {}", brief(&e)))?.into_json()?)
}

fn brief(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, _) => format!("HTTP {code}"),
        ureq::Error::Transport(t) => format!("接続の失敗: {}", t.kind()),
    }
}

// ---------- トークンの取得と更新 ----------

fn token_request(agent: &ureq::Agent, form: &[(&str, &str)]) -> std::result::Result<Value, (u16, Value)> {
    match agent.post(TOKEN_URL).send_form(form) {
        Ok(r) => r.into_json::<Value>().map_err(|_| (0, Value::Null)),
        Err(ureq::Error::Status(code, r)) => Err((code, r.into_json::<Value>().unwrap_or(Value::Null))),
        Err(ureq::Error::Transport(_)) => Err((0, Value::Null)),
    }
}

fn error_code(body: &Value) -> String {
    body["error"].as_str().or_else(|| body["error"]["code"].as_str()).or_else(|| body["code"].as_str()).unwrap_or("").to_string()
}

fn apply_token_response(c: &mut Cred, v: &Value) -> Result<()> {
    let access = v["access_token"].as_str().filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("トークンの応答に access_token がない"))?;
    c.access_token = access.to_string();
    if let Some(r) = v["refresh_token"].as_str().filter(|s| !s.is_empty()) {
        c.refresh_token = r.to_string();
    }
    if let Some(t) = v["id_token"].as_str().filter(|s| !s.is_empty()) {
        c.id_token = t.to_string();
    }
    c.token_type = v["token_type"].as_str().unwrap_or("Bearer").to_string();
    c.expires_in = v["expires_in"].as_i64().unwrap_or(3600);
    if let Some(s) = v["scope"].as_str() {
        let mut scopes: Vec<String> = s.split_whitespace().map(str::to_string).collect();
        scopes.sort();
        c.scopes = scopes;
    }
    c.expires_at = now_s() + c.expires_in;
    c.saved_at = util::rfc3339(util::utc_ns());
    Ok(())
}

fn refresh_locked(agent: &ureq::Agent, path: &Path, c: &mut Cred) -> std::result::Result<(), AuthError> {
    if c.refresh_token.is_empty() {
        return Err(AuthError::Reauth("更新トークンがない。`yatimata login openai` でログインし直すこと".into()));
    }
    let form = [("grant_type", "refresh_token"), ("client_id", c.client_id.as_str()), ("refresh_token", c.refresh_token.as_str()), ("resource", RESOURCE)];
    match token_request(agent, &form) {
        Ok(v) => {
            apply_token_response(c, &v).map_err(|e| AuthError::Transient(format!("{e:#}")))?;
            // 更新トークンは入れ替わる。新しいものを失うと復旧できないので、すぐ保存する。
            save(path, c).map_err(|e| AuthError::Transient(format!("更新した認証情報を保存できない: {e:#}")))?;
            Ok(())
        }
        Err((code, body)) => {
            let ec = error_code(&body);
            match ec.as_str() {
                "invalid_grant" | "invalid_refresh_token" | "token_expired" | "refresh_token_expired" | "refresh_token_invalidated" | "refresh_token_reused" => {
                    // 使えなくなったトークンは消す。登録(client_id)とホスト ID は残し、次のログインで使う。
                    c.access_token.clear();
                    c.refresh_token.clear();
                    c.expires_at = 0;
                    let _ = save(path, c);
                    Err(AuthError::Reauth(format!("更新トークンが使えない({ec})。`yatimata login openai` でログインし直すこと")))
                }
                "invalid_client" => Err(AuthError::Reauth("クライアントの登録が無効(invalid_client)".into())),
                _ => Err(AuthError::Transient(format!("トークンを更新できない(HTTP {code} {ec})"))),
            }
        }
    }
}

/// いま使えるアクセストークンを返す。期限が近ければ更新する。`force` は、接続先に断られたあとの取り直し。
pub fn access_token(agent: &ureq::Agent, path: &Path, force: bool) -> std::result::Result<String, AuthError> {
    let _lock = FileLock::acquire(path).map_err(|e| AuthError::Transient(format!("{e:#}")))?;
    // ロックを取ってから読む。待っている間に、別のプロセスが更新を済ませていることがある。
    let mut c = match load(path) {
        Ok(Some(c)) => c,
        Ok(None) => return Err(AuthError::Reauth("ログインしていない。`yatimata login openai` を実行すること".into())),
        Err(e) => return Err(AuthError::Reauth(format!("{e:#}"))),
    };
    if !c.plan_enabled() {
        return Err(AuthError::Reauth("ChatGPT プランの利用が許可されていない。ログインし直して、プランの利用に同意すること".into()));
    }
    let fresh = !c.access_token.is_empty() && c.expires_at - now_s() > REFRESH_MARGIN_S;
    if !fresh || force {
        refresh_locked(agent, path, &mut c)?;
    }
    Ok(c.access_token)
}

// ---------- ログイン ----------

/// ログインの 1 回の試み。URL を作り、コールバックを待ち、検証して保存する。
/// `announce` には、利用者に開いてもらう URL が渡る。
pub fn login(path: &Path, port: u16, new_registration: bool, announce: &dyn Fn(&str)) -> Result<Cred> {
    let agent = http();
    let previous = if new_registration { None } else { load(path)? }.filter(|c| c.client_id.starts_with("oaiapp_") || (!c.client_id.is_empty() && c.client_id != REGISTRATION_CLIENT));
    let host = host_id(path)?;
    // 受け口を先に開けてから、ブラウザを開いてもらう。
    let listener = TcpListener::bind(("127.0.0.1", port)).with_context(|| format!("127.0.0.1:{port} で待ち受けられない"))?;
    listener.set_nonblocking(true)?;
    let redirect_uri = format!("http://127.0.0.1:{port}{CALLBACK_PATH}");
    let (state, nonce, verifier) = (random_b64(32), random_b64(32), random_b64(48));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let mut q: Vec<(&str, String)> = Vec::new();
    match &previous {
        // 登録済み: 発行されたクライアント ID を使う。アプリ名は初回の登録でしか送らない。
        Some(c) => {
            q.push(("client_id", c.client_id.clone()));
            if !c.id_token.is_empty() {
                q.push(("id_token_hint", c.id_token.clone()));
            }
        }
        None => {
            q.push(("client_id", REGISTRATION_CLIENT.to_string()));
            q.push(("agent_name_hint", APP_NAME.to_string()));
        }
    }
    q.push(("ext_agent_host_id", host.clone()));
    q.push(("response_type", "code".into()));
    q.push(("redirect_uri", redirect_uri.clone()));
    q.push(("scope", SCOPES.into()));
    q.push(("resource", RESOURCE.into()));
    q.push(("state", state.clone()));
    q.push(("nonce", nonce.clone()));
    q.push(("code_challenge_method", "S256".into()));
    q.push(("code_challenge", challenge));
    let url = format!("{AUTHORIZE_URL}?{}", q.iter().map(|(k, v)| format!("{k}={}", urlencode(v))).collect::<Vec<_>>().join("&"));
    announce(&url);

    let params = wait_callback(&listener, &state)?;
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    if let Some(e) = get("error") {
        bail!("ログインが完了しなかった: {e}{}", if e == "access_denied" { "(同意が拒否された)" } else { "" });
    }
    let code = get("code").ok_or_else(|| anyhow!("コールバックに code がない"))?;
    let client_id = match (&previous, get("client_id")) {
        // 再認可で別のクライアント ID が返ってきたら、登録を置き換えずに拒む。
        (Some(c), Some(returned)) if returned != c.client_id => bail!("コールバックのクライアント ID が、保存済みの登録と一致しない"),
        (Some(c), _) => c.client_id.clone(),
        (None, Some(issued)) if issued != REGISTRATION_CLIENT && !issued.is_empty() => issued,
        (None, _) => bail!("登録が完了しなかった(発行されたクライアント ID が返ってこなかった)"),
    };

    let form = [("grant_type", "authorization_code"), ("client_id", client_id.as_str()), ("code", code.as_str()), ("code_verifier", verifier.as_str()), ("redirect_uri", redirect_uri.as_str()), ("resource", RESOURCE)];
    let tok = token_request(&agent, &form).map_err(|(status, body)| anyhow!("認可コードを交換できなかった(HTTP {status} {})", error_code(&body)))?;

    let id_token = tok["id_token"].as_str().ok_or_else(|| anyhow!("トークンの応答に id_token がない"))?;
    let discovery = fetch_json(&agent, DISCOVERY_URL)?;
    let jwks = fetch_json(&agent, discovery["jwks_uri"].as_str().ok_or_else(|| anyhow!("公開鍵の場所がわからない"))?)?;
    let claims = verify_id_token(id_token, &jwks, &client_id, &nonce, now_s())?;
    let subject = claims["sub"].as_str().unwrap_or("").to_string();
    if let Some(c) = &previous {
        if !c.subject.is_empty() && c.subject != subject {
            bail!("保存済みの登録とは別のアカウントでログインされた。別のアカウントを使うなら --new を付けること");
        }
    }

    let mut cred = Cred { client_id, ext_agent_host_id: host, issuer: ISSUER.into(), subject, email: claims["email"].as_str().unwrap_or("").to_string(), ..Default::default() };
    apply_token_response(&mut cred, &tok)?;
    if tok["scope"].as_str().is_none() {
        // 応答に scope がなければ、コールバックの値を使う。
        let mut scopes: Vec<String> = get("scope").unwrap_or_default().split_whitespace().map(str::to_string).collect();
        scopes.sort();
        cred.scopes = scopes;
    }
    let _lock = FileLock::acquire(path)?;
    save(path, &cred)?;
    Ok(cred)
}

/// ループバックで、認可サーバーからの戻りを 1 つ待つ。state が一致するものだけを受け取る。
fn wait_callback(listener: &TcpListener, state: &str) -> Result<Vec<(String, String)>> {
    let started = Instant::now();
    loop {
        if started.elapsed() > LOGIN_WAIT {
            bail!("ブラウザからの戻りが来なかった(時間切れ)");
        }
        let (stream, _) = match listener.accept() {
            Ok(x) => x,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        stream.set_nonblocking(false).ok();
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let mut line = String::new();
        if BufReader::new(std::io::Read::take(&stream, 16 << 10)).read_line(&mut line).is_err() {
            continue;
        }
        let target = line.split_whitespace().nth(1).unwrap_or("");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let params = parse_query(query);
        let ok = path == CALLBACK_PATH && params.iter().any(|(k, v)| k == "state" && util::ct_eq(v.as_bytes(), state.as_bytes()));
        let (status, body) = if ok {
            ("200 OK", "<!doctype html><meta charset=utf-8><title>Yatimata</title><p>Yatimata: sign-in received. You can close this tab and return to the terminal.</p>")
        } else {
            ("400 Bad Request", "<!doctype html><meta charset=utf-8><title>Yatimata</title><p>Not the expected sign-in callback.</p>")
        };
        let mut s = &stream;
        let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
        let _ = s.flush();
        if ok {
            return Ok(params);
        }
    }
}

/// ログアウト。更新できるセッションを取り消し、手元のトークンを消す。登録とホスト ID は残す。
pub fn logout(path: &Path) -> Result<bool> {
    let _lock = FileLock::acquire(path)?;
    let Some(mut c) = load(path)? else { return Ok(true) };
    let agent = http();
    let mut revoked = c.refresh_token.is_empty();
    if !revoked {
        if let Some(ep) = fetch_json(&agent, DISCOVERY_URL).ok().and_then(|d| d["revocation_endpoint"].as_str().map(str::to_string)).filter(|u| u.starts_with("https://auth.openai.com/")) {
            revoked = agent.post(&ep).send_form(&[("token", c.refresh_token.as_str()), ("token_type_hint", "refresh_token"), ("client_id", c.client_id.as_str())]).is_ok();
        }
    }
    c.access_token.clear();
    c.refresh_token.clear();
    c.id_token.clear();
    c.expires_at = 0;
    save(path, &c)?;
    Ok(revoked)
}

/// このアカウントで使えるモデルの一覧(slug と表示名)。
pub fn list_models(agent: &ureq::Agent, token: &str) -> Result<Vec<(String, String)>> {
    let v: Value = agent.get(MODELS_URL).set("authorization", &format!("Bearer {token}")).call().map_err(|e| anyhow!("モデルの一覧を取得できない: {}", brief(&e)))?.into_json()?;
    let list = v["models"].as_array().or_else(|| v["data"].as_array()).cloned().unwrap_or_default();
    Ok(list
        .iter()
        .filter(|m| m["visibility"].is_null() || m["visibility"] == "list")
        .filter_map(|m| {
            let slug = m["slug"].as_str().or_else(|| m["id"].as_str())?;
            Some((slug.to_string(), m["display_name"].as_str().unwrap_or(slug).to_string()))
        })
        .collect())
}

/// 認証情報の置き場所の既定。
pub fn default_path(base: &Path) -> PathBuf {
    base.join("secrets").join("openai_siwc.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_encoding_round_trips() {
        let s = "http://127.0.0.1:1455/auth/callback?a=b c&d=é";
        assert_eq!(urlencode("openid profile"), "openid%20profile");
        assert_eq!(urldecode(&urlencode(s)), s);
        assert_eq!(urldecode("a+b%2Bc%"), "a b+c%");
        let q = parse_query("code=abc&scope=openid+email&state=x%2Fy");
        assert_eq!(q[1], ("scope".to_string(), "openid email".to_string()));
        assert_eq!(q[2].1, "x/y");
    }

    #[test]
    fn host_id_is_stable_and_private() {
        let dir = std::env::temp_dir().join(format!("yati-siwc-{}", util::new_id("t")));
        let p = dir.join("cred.json");
        let a = host_id(&p).unwrap();
        assert!(a.starts_with("urn:uuid:") && a.len() == 9 + 36);
        assert_eq!(host_id(&p).unwrap(), a);
        let mode = std::fs::metadata(p.with_extension("host_id")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        save(&p, &Cred { client_id: "oaiapp_x".into(), ext_agent_host_id: a, ..Default::default() }).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn id_token_with_bad_signature_or_shape_is_rejected() {
        let enc = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let header = enc(serde_json::json!({"alg": "RS256", "kid": "k1"}));
        let payload = enc(serde_json::json!({"iss": ISSUER, "aud": "oaiapp_x", "exp": 9_999_999_999i64, "nonce": "n", "sub": "s"}));
        let token = format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode([0u8; 256]));
        // 2048 ビットの法(中身は適当)。署名は一致しない。
        let jwks = serde_json::json!({"keys": [{"kty": "RSA", "kid": "k1", "n": URL_SAFE_NO_PAD.encode([0xffu8; 256]), "e": "AQAB"}]});
        assert!(verify_id_token(&token, &jwks, "oaiapp_x", "n", 1).is_err());
        // 署名なし(alg=none)は受け付けない。
        let none = format!("{}.{payload}.{}", enc(serde_json::json!({"alg": "none"})), URL_SAFE_NO_PAD.encode([0u8; 4]));
        assert!(verify_id_token(&none, &jwks, "oaiapp_x", "n", 1).unwrap_err().to_string().contains("署名方式"));
        assert!(verify_id_token("a.b", &jwks, "oaiapp_x", "n", 1).is_err());
    }

    #[test]
    fn token_response_replaces_the_rotating_tokens_together() {
        let mut c = Cred { client_id: "oaiapp_x".into(), refresh_token: "old".into(), ..Default::default() };
        apply_token_response(&mut c, &serde_json::json!({"access_token": "a1", "refresh_token": "new", "expires_in": 3600, "scope": "openid chatgpt.tokens.use.direct"})).unwrap();
        assert_eq!((c.access_token.as_str(), c.refresh_token.as_str()), ("a1", "new"));
        assert!(c.plan_enabled() && c.expires_at > now_s() + 3000);
        assert!(apply_token_response(&mut c, &serde_json::json!({"error": "x"})).is_err());
    }
}
