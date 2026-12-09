//! Sign in with ChatGPT (authentication for calling the Responses API on the ChatGPT plan quota), following
//! OpenAI's procedure for local open-source apps: https://developers.openai.com/siwc/token-sharing-open-source
//!
//! - Authorization code flow + PKCE for a public client (no secret), registered dynamically on first use. The callback is
//!   fixed to `http://127.0.0.1:<port>/auth/callback`; on headless hosts, reach it through SSH port forwarding.
//! - Credentials are written atomically to one 0600 file that only the Model Gateway process reads.
//!   They never appear in records, graphs, model inputs or logs.
//! - The access token lasts 1 hour and the refresh token 30 days; both rotate on every refresh,
//!   so refreshes are serialized with a file lock.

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
/// Scope required to use the ChatGPT plan. Without it, no inference is attempted.
pub const PLAN_SCOPE: &str = "chatgpt.tokens.use.direct";
const REGISTRATION_CLIENT: &str = "dynamic_agent_client";
/// App name shown on the consent screen. Every installation uses the same name.
const APP_NAME: &str = "Yatimata";
const CALLBACK_PATH: &str = "/auth/callback";
pub const DEFAULT_PORT: u16 = 1455;
/// Refresh this long before expiry.
const REFRESH_MARGIN_S: i64 = 300;
const LOGIN_WAIT: Duration = Duration::from_secs(900);

/// The stored credential. Its shape follows the example in OpenAI's guide.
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
    /// Access token expiry (UNIX seconds).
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

/// Why a token could not be obtained from the credential. Lets the caller tell whether a retry makes sense.
#[derive(Debug)]
pub enum AuthError {
    /// A new login is needed (not logged in, refresh token revoked, scope not granted).
    Reauth(String),
    /// A temporary failure. Keep the credential and retry later.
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
    getrandom::getrandom(&mut b).expect("the OS random source is available");
    b
}

fn random_b64(n: usize) -> String {
    URL_SAFE_NO_PAD.encode(random(n))
}

/// URL-encode a query value (everything except RFC 3986 unreserved characters).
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
    // Do not follow redirects, so an allowed endpoint cannot bounce us to another host.
    ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(20)).timeout(Duration::from_secs(60)).redirects(0).build()
}

// ---------- Storage ----------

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
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).with_context(|| format!("cannot write: {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load(path: &Path) -> Result<Option<Cred>> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b).with_context(|| format!("the credential file is corrupt: {}", path.display()))?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("cannot read the credential: {}: {e}", path.display())),
    }
}

pub fn save(path: &Path, c: &Cred) -> Result<()> {
    write_private(path, &serde_json::to_vec_pretty(c)?)
}

/// Identifier of this host. Chosen before the first login and reused from then on.
/// It neither identifies the user nor is it a credential.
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

/// Lock that keeps two processes from refreshing at the same time.
struct FileLock(std::fs::File);

impl FileLock {
    fn acquire(cred_path: &Path) -> Result<FileLock> {
        ensure_dir(cred_path)?;
        let p = cred_path.with_extension("lock");
        let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&p)?;
        use std::os::fd::AsRawFd;
        // SAFETY: flock on the descriptor of an open file.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            bail!("cannot take the credential lock");
        }
        Ok(FileLock(f))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: as above.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

// ---------- ID token verification ----------

fn jwt_parts(token: &str) -> Result<(Value, Value, Vec<u8>, String)> {
    let mut it = token.split('.');
    let (h, p, s) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""));
    if h.is_empty() || p.is_empty() || s.is_empty() || it.next().is_some() {
        bail!("malformed ID token");
    }
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).map_err(|_| anyhow!("cannot read the ID token header"))?)?;
    let payload: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).map_err(|_| anyhow!("cannot read the ID token payload"))?)?;
    let sig = URL_SAFE_NO_PAD.decode(s).map_err(|_| anyhow!("cannot read the ID token signature"))?;
    Ok((header, payload, sig, format!("{h}.{p}")))
}

/// Check the signature (RS256) and the issuer, audience, expiry and nonce. Returns the verified payload.
pub fn verify_id_token(token: &str, jwks: &Value, client_id: &str, nonce: &str, now: i64) -> Result<Value> {
    let (header, payload, sig, signed) = jwt_parts(token)?;
    if header["alg"] != "RS256" {
        bail!("unsupported ID token signature algorithm: {}", header["alg"]);
    }
    let kid = header["kid"].as_str().unwrap_or("");
    let key = jwks["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|k| k["kty"] == "RSA" && (kid.is_empty() || k["kid"] == kid))
        .ok_or_else(|| anyhow!("the ID token's signing key is not among the published keys"))?;
    let n = URL_SAFE_NO_PAD.decode(key["n"].as_str().unwrap_or("")).map_err(|_| anyhow!("cannot read the public key"))?;
    let e = URL_SAFE_NO_PAD.decode(key["e"].as_str().unwrap_or("")).map_err(|_| anyhow!("cannot read the public key"))?;
    ring::signature::RsaPublicKeyComponents { n: &n, e: &e }
        .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &sig)
        .map_err(|_| anyhow!("ID token signature mismatch"))?;
    if payload["iss"] != ISSUER {
        bail!("wrong ID token issuer");
    }
    let aud_ok = match &payload["aud"] {
        Value::String(s) => s == client_id,
        Value::Array(a) => a.iter().any(|v| v == client_id),
        _ => false,
    };
    if !aud_ok {
        bail!("the ID token is not addressed to this client");
    }
    if payload["exp"].as_i64().unwrap_or(0) <= now {
        bail!("the ID token has expired");
    }
    if payload["nonce"].as_str().unwrap_or("") != nonce {
        bail!("ID token nonce mismatch");
    }
    if payload["sub"].as_str().unwrap_or("").is_empty() {
        bail!("the ID token has no sub");
    }
    Ok(payload)
}

fn fetch_json(agent: &ureq::Agent, url: &str) -> Result<Value> {
    if !url.starts_with("https://auth.openai.com/") {
        bail!("unexpected endpoint: {url}");
    }
    Ok(agent.get(url).call().map_err(|e| anyhow!("cannot fetch {url}: {}", brief(&e)))?.into_json()?)
}

fn brief(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, _) => format!("HTTP {code}"),
        ureq::Error::Transport(t) => format!("connection failed: {}", t.kind()),
    }
}

// ---------- Obtaining and refreshing tokens ----------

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
    let access = v["access_token"].as_str().filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("the token response has no access_token"))?;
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
        return Err(AuthError::Reauth("no refresh token. Log in again with `yatimata login openai`".into()));
    }
    let form = [("grant_type", "refresh_token"), ("client_id", c.client_id.as_str()), ("refresh_token", c.refresh_token.as_str()), ("resource", RESOURCE)];
    match token_request(agent, &form) {
        Ok(v) => {
            apply_token_response(c, &v).map_err(|e| AuthError::Transient(format!("{e:#}")))?;
            // The refresh token rotates. Losing the new one is unrecoverable, so save it right away.
            save(path, c).map_err(|e| AuthError::Transient(format!("cannot save the refreshed credential: {e:#}")))?;
            Ok(())
        }
        Err((code, body)) => {
            let ec = error_code(&body);
            match ec.as_str() {
                "invalid_grant" | "invalid_refresh_token" | "token_expired" | "refresh_token_expired" | "refresh_token_invalidated" | "refresh_token_reused" => {
                    // Drop the rejected tokens. Keep the registration (client_id) and the host ID for the next login.
                    c.access_token.clear();
                    c.refresh_token.clear();
                    c.expires_at = 0;
                    let _ = save(path, c);
                    Err(AuthError::Reauth(format!("the refresh token no longer works ({ec}). Log in again with `yatimata login openai`")))
                }
                "invalid_client" => Err(AuthError::Reauth("the client registration is invalid (invalid_client)".into())),
                _ => Err(AuthError::Transient(format!("cannot refresh the token (HTTP {code} {ec})"))),
            }
        }
    }
}

/// Return an access token that works now, refreshing it if it is close to expiry. `force` re-fetches after the endpoint rejected one.
pub fn access_token(agent: &ureq::Agent, path: &Path, force: bool) -> std::result::Result<String, AuthError> {
    let _lock = FileLock::acquire(path).map_err(|e| AuthError::Transient(format!("{e:#}")))?;
    // Take the lock before reading. Another process may have finished refreshing while we waited.
    let mut c = match load(path) {
        Ok(Some(c)) => c,
        Ok(None) => return Err(AuthError::Reauth("not logged in. Run `yatimata login openai`".into())),
        Err(e) => return Err(AuthError::Reauth(format!("{e:#}"))),
    };
    if !c.plan_enabled() {
        return Err(AuthError::Reauth("use of the ChatGPT plan has not been granted. Log in again and consent to plan usage".into()));
    }
    let fresh = !c.access_token.is_empty() && c.expires_at - now_s() > REFRESH_MARGIN_S;
    if !fresh || force {
        refresh_locked(agent, path, &mut c)?;
    }
    Ok(c.access_token)
}

// ---------- Login ----------

/// One login attempt: build the URL, wait for the callback, verify and save.
/// `announce` receives the URL the user should open.
pub fn login(path: &Path, port: u16, new_registration: bool, announce: &dyn Fn(&str)) -> Result<Cred> {
    let agent = http();
    let previous = if new_registration { None } else { load(path)? }.filter(|c| c.client_id.starts_with("oaiapp_") || (!c.client_id.is_empty() && c.client_id != REGISTRATION_CLIENT));
    let host = host_id(path)?;
    // Open the listener first, then ask for the browser to be opened.
    let listener = TcpListener::bind(("127.0.0.1", port)).with_context(|| format!("cannot listen on 127.0.0.1:{port}"))?;
    listener.set_nonblocking(true)?;
    let redirect_uri = format!("http://127.0.0.1:{port}{CALLBACK_PATH}");
    let (state, nonce, verifier) = (random_b64(32), random_b64(32), random_b64(48));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let mut q: Vec<(&str, String)> = Vec::new();
    match &previous {
        // Already registered: use the issued client ID. The app name is only sent on first registration.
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
        bail!("login did not complete: {e}{}", if e == "access_denied" { " (consent was denied)" } else { "" });
    }
    let code = get("code").ok_or_else(|| anyhow!("the callback has no code"))?;
    let client_id = match (&previous, get("client_id")) {
        // If re-authorization returns a different client ID, refuse instead of replacing the registration.
        (Some(c), Some(returned)) if returned != c.client_id => bail!("the client ID in the callback does not match the stored registration"),
        (Some(c), _) => c.client_id.clone(),
        (None, Some(issued)) if issued != REGISTRATION_CLIENT && !issued.is_empty() => issued,
        (None, _) => bail!("registration did not complete (no issued client ID came back)"),
    };

    let form = [("grant_type", "authorization_code"), ("client_id", client_id.as_str()), ("code", code.as_str()), ("code_verifier", verifier.as_str()), ("redirect_uri", redirect_uri.as_str()), ("resource", RESOURCE)];
    let tok = token_request(&agent, &form).map_err(|(status, body)| anyhow!("could not exchange the authorization code (HTTP {status} {})", error_code(&body)))?;

    let id_token = tok["id_token"].as_str().ok_or_else(|| anyhow!("the token response has no id_token"))?;
    let discovery = fetch_json(&agent, DISCOVERY_URL)?;
    let jwks = fetch_json(&agent, discovery["jwks_uri"].as_str().ok_or_else(|| anyhow!("the location of the public keys is unknown"))?)?;
    let claims = verify_id_token(id_token, &jwks, &client_id, &nonce, now_s())?;
    let subject = claims["sub"].as_str().unwrap_or("").to_string();
    if let Some(c) = &previous {
        if !c.subject.is_empty() && c.subject != subject {
            bail!("logged in with a different account than the stored registration. Pass --new to use another account");
        }
    }

    let mut cred = Cred { client_id, ext_agent_host_id: host, issuer: ISSUER.into(), subject, email: claims["email"].as_str().unwrap_or("").to_string(), ..Default::default() };
    apply_token_response(&mut cred, &tok)?;
    if tok["scope"].as_str().is_none() {
        // If the response has no scope, use the value from the callback.
        let mut scopes: Vec<String> = get("scope").unwrap_or_default().split_whitespace().map(str::to_string).collect();
        scopes.sort();
        cred.scopes = scopes;
    }
    let _lock = FileLock::acquire(path)?;
    save(path, &cred)?;
    Ok(cred)
}

/// Wait on loopback for one return from the authorization server. Only one with a matching state is accepted.
fn wait_callback(listener: &TcpListener, state: &str) -> Result<Vec<(String, String)>> {
    let started = Instant::now();
    loop {
        if started.elapsed() > LOGIN_WAIT {
            bail!("no return from the browser (timed out)");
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

/// Log out: revoke the refreshable session and delete the local tokens. The registration and host ID stay.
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

/// Models this account can use (slug and display name).
pub fn list_models(agent: &ureq::Agent, token: &str) -> Result<Vec<(String, String)>> {
    let v: Value = agent.get(MODELS_URL).set("authorization", &format!("Bearer {token}")).call().map_err(|e| anyhow!("cannot fetch the model list: {}", brief(&e)))?.into_json()?;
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

/// Default location of the credential.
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
        // A 2048-bit modulus (arbitrary content). The signature does not match.
        let jwks = serde_json::json!({"keys": [{"kty": "RSA", "kid": "k1", "n": URL_SAFE_NO_PAD.encode([0xffu8; 256]), "e": "AQAB"}]});
        assert!(verify_id_token(&token, &jwks, "oaiapp_x", "n", 1).is_err());
        // Unsigned tokens (alg=none) are not accepted.
        let none = format!("{}.{payload}.{}", enc(serde_json::json!({"alg": "none"})), URL_SAFE_NO_PAD.encode([0u8; 4]));
        assert!(verify_id_token(&none, &jwks, "oaiapp_x", "n", 1).unwrap_err().to_string().contains("signature algorithm"));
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
