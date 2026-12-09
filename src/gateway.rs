//! Model Gateway. An independent proxy that handles model calls and authentication.
//!
//! Only endpoints in the model manifest (models.toml) are reachable; redirects are not followed. Whether data may
//! be sent is decided by the data class on the pass signed by the kernel, which the worker cannot change.
//! Credentials are read only by this process and never appear in records, graphs or model inputs.
//! API failures are retried with an upper limit. A refusal on safety policy is returned as is and never forwarded
//! to another model; for the same reason the Anthropic API's server-side fallback (`fallbacks`) is not used.

use crate::effect::DataClass;
use crate::models::{self, Claims, Manifest, ModelDef};
use crate::rpc;
use crate::siwc;
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Kinds of model response.
pub mod kind {
    pub const COMPLETE: &str = "complete";
    pub const REFUSAL: &str = "refusal";
    /// A thin, hedged answer. No tool was used and the requested form of result was not returned.
    pub const HEDGED: &str = "hedged";
    /// Cut off midway (output limit, API interruption).
    pub const INTERRUPTED: &str = "interrupted";
}

/// Causes of refusal and failure.
pub mod cause {
    pub const API_ERROR: &str = "api_error";
    pub const CONTEXT_OVERFLOW: &str = "context_overflow";
    pub const DATA_CONFIDENTIALITY: &str = "data_confidentiality";
    pub const SAFETY_POLICY: &str = "safety_policy";
    pub const BUDGET: &str = "budget";
    pub const AUTH_REQUIRED: &str = "auth_required";
    /// The subscription quota is used up. No retry and no switch to another billing path.
    pub const USAGE_LIMIT: &str = "usage_limit";
}

const ANTHROPIC_VERSION: &str = "2026-10-21";
const MAX_RETRIES: u32 = 2;
const DEFAULT_MAX_TOKENS: u64 = 16_000;
const MAX_REQUEST_LINE: u64 = 16 << 20;

pub struct Gateway {
    manifest: Manifest,
    key: Vec<u8>,
    kernel_socket: PathBuf,
    base: PathBuf,
    http: ureq::Agent,
}

/// A provider's response, normalized into the common shape.
struct ProviderReply {
    content: Vec<Value>,
    stop_reason: String,
    stop_details: Value,
    input_tokens: i64,
    output_tokens: i64,
    reasoning_tokens: i64,
}

enum ProviderError {
    Transient(String),
    Fatal { cause: &'static str, detail: String },
    /// The endpoint refused the request itself on safety policy grounds.
    /// No retry, no rephrasing, and no routing to another model.
    Refused { code: String, detail: String },
}

/// Host-level assistant call, used by the settings pages of the console. There is no run and no kernel here,
/// so no grant or budget to check. To keep it narrow: only the `assistant` role's model is used, the output is
/// capped, and the caller rate-limits and logs. A safety refusal is returned as such: no retry, no other model.
pub fn host_assistant_call(models_path: &Path, cred_base: &Path, params: &Value) -> Result<Value> {
    let manifest = Manifest::load(models_path)?;
    let id = manifest.assistant.first().cloned().ok_or_else(|| anyhow!("no model is assigned to the assistant role in the global model settings"))?;
    let m = manifest.get(&id).cloned().ok_or_else(|| anyhow!("the assistant model {id} is not defined"))?;
    if m.provider == "scripted" {
        bail!("the assistant role is assigned to a scripted model");
    }
    let gw = Gateway::new(manifest, Vec::new(), Path::new("/nonexistent"), cred_base);
    let req = json!({
        "system": params["system"], "messages": params["messages"], "tools": params["tools"],
        "max_tokens": params["max_tokens"].as_u64().unwrap_or(700).min(1000),
    });
    let mut attempt = 0;
    loop {
        let r = match m.provider.as_str() {
            "anthropic" => gw.call_anthropic(&m, &req),
            "openai_compat" => gw.call_openai(&m, &req),
            "openai_siwc" => gw.call_siwc(&m, &req),
            other => bail!("unknown provider: {other}"),
        };
        match r {
            Ok(reply) => return Ok(json!({"content": reply.content, "stop_reason": reply.stop_reason, "model": m.api_model(), "tokens": reply.input_tokens + reply.output_tokens})),
            Err(ProviderError::Refused { .. }) => return Ok(json!({"content": [], "stop_reason": "refusal", "model": m.api_model()})),
            Err(ProviderError::Transient(_)) if attempt < 1 => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(800));
            }
            Err(ProviderError::Transient(detail)) => bail!("temporary failure: {detail}"),
            Err(ProviderError::Fatal { cause, detail }) => bail!("{cause}: {detail}"),
        }
    }
}

fn estimate_tokens(v: &Value) -> i64 {
    (v.to_string().chars().count() / 4) as i64
}

impl Gateway {
    pub fn new(manifest: Manifest, key: Vec<u8>, kernel_socket: &Path, base: &Path) -> Gateway {
        let http = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(20))
            // A single response can take minutes on hard jobs.
            .timeout(Duration::from_secs(900))
            // Do not follow redirects, so an allowed endpoint cannot bounce us to another host.
            .redirects(0)
            .build();
        Gateway { manifest, key, kernel_socket: kernel_socket.to_path_buf(), base: base.to_path_buf(), http }
    }

    fn kernel(&self, method: &str, mut body: Value) -> Result<Value> {
        let proof = models::proof(&self.key, method, &body);
        body["proof"] = json!(proof);
        rpc::call(&self.kernel_socket, method, body, Duration::from_secs(30))
    }

    /// Read the credential, on every call: short-lived tokens are refreshed externally.
    fn credential(&self, m: &ModelDef) -> Option<String> {
        if let Some(f) = &m.auth_file {
            let p = if Path::new(f).is_absolute() { PathBuf::from(f) } else { self.base.join(f) };
            if let Ok(s) = std::fs::read_to_string(p) {
                return Some(s.trim().to_string());
            }
        }
        m.auth_env.as_ref().and_then(|e| std::env::var(e).ok()).filter(|s| !s.is_empty())
    }

    fn http_error(e: ureq::Error) -> ProviderError {
        match e {
            ureq::Error::Status(code, resp) => {
                let body = resp.into_string().unwrap_or_default();
                // The body carries no credentials, but truncate it anyway before handling it.
                let detail = format!("HTTP {code}: {}", util::sanitize_untrusted(&body, 300));
                let lower = body.to_lowercase();
                match code {
                    401 | 403 => ProviderError::Fatal { cause: cause::AUTH_REQUIRED, detail },
                    413 => ProviderError::Fatal { cause: cause::CONTEXT_OVERFLOW, detail },
                    400 if lower.contains("prompt is too long") || lower.contains("context length") || lower.contains("context window") || lower.contains("maximum context") => {
                        ProviderError::Fatal { cause: cause::CONTEXT_OVERFLOW, detail }
                    }
                    408 | 409 | 429 | 500..=599 => ProviderError::Transient(detail),
                    _ => ProviderError::Fatal { cause: cause::API_ERROR, detail },
                }
            }
            ureq::Error::Transport(t) => ProviderError::Transient(format!("connection failed: {}", t.kind())),
        }
    }

    // ---------- Anthropic(Messages API) ----------

    fn call_anthropic(&self, m: &ModelDef, req: &Value) -> std::result::Result<ProviderReply, ProviderError> {
        let Some(cred) = self.credential(m) else {
            return Err(ProviderError::Fatal { cause: cause::AUTH_REQUIRED, detail: "no credentials configured".into() });
        };
        let mut body = json!({
            "model": m.api_model(),
            "max_tokens": req.get("max_tokens").and_then(|v| v.as_u64()).unwrap_or(DEFAULT_MAX_TOKENS).min(m.max_output_tokens.unwrap_or(u64::MAX)),
            // Tool names may not contain dots, so they are sent as `wifi__capture` (calls in the history too).
            "messages": rename_tool_uses(req.get("messages").cloned().unwrap_or(json!([])), &fn_name),
        });
        // Sampling settings and thinking are not sent (left to the defaults of this API version).
        if let Some(s) = req.get("system").filter(|v| !v.is_null()) {
            body["system"] = s.clone();
        }
        if let Some(t) = req.get("tools").and_then(|v| v.as_array()).filter(|a| !a.is_empty()) {
            let tools: Vec<Value> = t
                .iter()
                .map(|tool| {
                    let mut tool = tool.clone();
                    if let Some(n) = tool["name"].as_str().map(fn_name) {
                        tool["name"] = json!(n);
                    }
                    tool
                })
                .collect();
            body["tools"] = json!(tools);
        }
        let mut r = self.http.post(m.endpoint.as_deref().unwrap_or("")).set("content-type", "application/json").set("anthropic-version", ANTHROPIC_VERSION);
        r = match m.auth_scheme.as_deref() {
            Some("bearer") => r.set("authorization", &format!("Bearer {cred}")).set("anthropic-beta", "oauth-2025-04-20"),
            _ => r.set("x-api-key", &cred),
        };
        let v: Value = r.send_json(body).map_err(Self::http_error)?.into_json().map_err(|e| ProviderError::Transient(format!("cannot read the response: {e}")))?;
        let u = &v["usage"];
        Ok(ProviderReply {
            // The content, thinking blocks included, is kept unchanged so it can be sent back as is.
            // Only tool-call names change (back to the `wifi.capture` form the kernel knows).
            content: rename_tool_uses(json!([{"role": "assistant", "content": v["content"].as_array().cloned().unwrap_or_default()}]), &cap_name)[0]["content"].as_array().cloned().unwrap_or_default(),
            stop_reason: v["stop_reason"].as_str().unwrap_or("").to_string(),
            stop_details: v["stop_details"].clone(),
            input_tokens: u["input_tokens"].as_i64().unwrap_or(0) + u["cache_read_input_tokens"].as_i64().unwrap_or(0) + u["cache_creation_input_tokens"].as_i64().unwrap_or(0),
            output_tokens: u["output_tokens"].as_i64().unwrap_or(0),
            reasoning_tokens: 0,
        })
    }

    // ---------- OpenAI-compatible (chat completions) ----------

    fn to_openai_messages(req: &Value) -> Vec<Value> {
        let mut out = Vec::new();
        if let Some(s) = req.get("system").and_then(|v| v.as_str()) {
            out.push(json!({"role": "system", "content": s}));
        }
        for msg in req.get("messages").and_then(|v| v.as_array()).into_iter().flatten() {
            let role = msg["role"].as_str().unwrap_or("user");
            let blocks: Vec<Value> = match &msg["content"] {
                Value::String(s) => vec![json!({"type": "text", "text": s})],
                Value::Array(a) => a.clone(),
                _ => vec![],
            };
            let text: String = blocks.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect::<Vec<_>>().join("\n");
            if role == "assistant" {
                let calls: Vec<Value> = blocks
                    .iter()
                    .filter(|b| b["type"] == "tool_use")
                    .map(|b| json!({"id": b["id"], "type": "function", "function": {"name": b["name"].as_str().map(fn_name), "arguments": b["input"].to_string()}}))
                    .collect();
                let mut m = json!({"role": "assistant", "content": text});
                if !calls.is_empty() {
                    m["tool_calls"] = json!(calls);
                }
                out.push(m);
            } else {
                for b in blocks.iter().filter(|b| b["type"] == "tool_result") {
                    let content = match &b["content"] {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    out.push(json!({"role": "tool", "tool_call_id": b["tool_use_id"], "content": content}));
                }
                if !text.is_empty() {
                    out.push(json!({"role": "user", "content": text}));
                }
            }
        }
        out
    }

    fn call_openai(&self, m: &ModelDef, req: &Value) -> std::result::Result<ProviderReply, ProviderError> {
        let mut body = json!({
            "model": m.api_model(),
            "messages": Self::to_openai_messages(req),
        });
        // The output limit is `max_completion_tokens` at OpenAI and `max_tokens` at other endpoints speaking the same format.
        let limit = req.get("max_tokens").and_then(|v| v.as_u64()).unwrap_or(DEFAULT_MAX_TOKENS).min(m.max_output_tokens.unwrap_or(u64::MAX));
        let key = if m.endpoint.as_deref().map(|e| e.starts_with("https://api.openai.com/")).unwrap_or(false) { "max_completion_tokens" } else { "max_tokens" };
        body[key] = json!(limit);
        let tools: Vec<Value> = req
            .get("tools")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .map(|t| json!({"type": "function", "function": {"name": t["name"].as_str().map(fn_name), "description": t["description"], "parameters": t["input_schema"]}}))
            .collect();
        if !tools.is_empty() {
            body["tools"] = json!(tools);
        }
        let mut r = self.http.post(m.endpoint.as_deref().unwrap_or("")).set("content-type", "application/json");
        if let Some(cred) = self.credential(m) {
            r = r.set("authorization", &format!("Bearer {cred}"));
        }
        let v: Value = r.send_json(body).map_err(Self::http_error)?.into_json().map_err(|e| ProviderError::Transient(format!("cannot read the response: {e}")))?;
        let choice = &v["choices"][0];
        let msg = &choice["message"];
        let mut content = Vec::new();
        if let Some(t) = msg["content"].as_str().filter(|t| !t.is_empty()) {
            content.push(json!({"type": "text", "text": t}));
        }
        for c in msg["tool_calls"].as_array().into_iter().flatten() {
            // Arguments come back as a JSON string. Unreadable ones become empty and are left to the kernel's schema validation.
            let input: Value = c["function"]["arguments"].as_str().and_then(|a| serde_json::from_str(a).ok()).unwrap_or(json!({}));
            content.push(json!({"type": "tool_use", "id": c["id"], "name": c["function"]["name"].as_str().map(cap_name), "input": input}));
        }
        let refused = msg["refusal"].as_str().map(|r| !r.is_empty()).unwrap_or(false);
        let stop_reason = match choice["finish_reason"].as_str().unwrap_or("") {
            _ if refused => "refusal",
            "content_filter" => "refusal",
            "length" => "max_tokens",
            "tool_calls" => "tool_use",
            _ => "end_turn",
        };
        let u = &v["usage"];
        Ok(ProviderReply {
            content,
            stop_reason: stop_reason.to_string(),
            stop_details: if refused { json!({"type": "refusal", "explanation": msg["refusal"]}) } else { Value::Null },
            input_tokens: u["prompt_tokens"].as_i64().unwrap_or(0),
            output_tokens: u["completion_tokens"].as_i64().unwrap_or(0),
            reasoning_tokens: u["completion_tokens_details"]["reasoning_tokens"].as_i64().unwrap_or(0),
        })
    }

    // ---------- OpenAI Responses API (Sign in with ChatGPT, ChatGPT plan quota) ----------

    fn siwc_cred_path(&self, m: &ModelDef) -> PathBuf {
        match &m.auth_file {
            Some(f) if Path::new(f).is_absolute() => PathBuf::from(f),
            Some(f) => self.base.join(f),
            None => siwc::default_path(&self.base),
        }
    }

    fn call_siwc(&self, m: &ModelDef, req: &Value) -> std::result::Result<ProviderReply, ProviderError> {
        let path = self.siwc_cred_path(m);
        let body = responses_body(m, req);
        let mut force = false;
        loop {
            let token = siwc::access_token(&self.http, &path, force).map_err(|e| match e {
                siwc::AuthError::Reauth(detail) => ProviderError::Fatal { cause: cause::AUTH_REQUIRED, detail },
                siwc::AuthError::Transient(detail) => ProviderError::Transient(detail),
            })?;
            let r = self.http.post(siwc::RESPONSES_URL).set("content-type", "application/json").set("accept", "text/event-stream").set("authorization", &format!("Bearer {token}")).send_json(&body);
            match r {
                Ok(resp) => return read_responses_stream(BufReader::new(resp.into_reader())),
                // If a token that should still be valid is rejected, fetch a new one once.
                Err(ureq::Error::Status(401, _)) if !force => force = true,
                Err(ureq::Error::Status(code, resp)) => return Err(siwc_http_error(code, &resp.into_string().unwrap_or_default())),
                Err(ureq::Error::Transport(t)) => return Err(ProviderError::Transient(format!("connection failed: {}", t.kind()))),
            }
        }
    }

    // ---------- Scripted (returns fixed responses; for tests, the demo and fault injection) ----------

    fn script_step(&self, m: &ModelDef, role: &str, meta: &Value, context: &str) -> Result<Value> {
        let path = m.script.as_deref().ok_or_else(|| anyhow!("no script"))?;
        let p = if Path::new(path).is_absolute() { PathBuf::from(path) } else { self.base.join(path) };
        let script: Value = serde_json::from_str(&std::fs::read_to_string(&p).with_context(|| format!("cannot read the script: {}", p.display()))?).context("the script is not JSON")?;
        let part = &script[role];
        // A role's script is either a list of steps or a table looked up by a word in the job objective.
        let steps = match part {
            Value::Array(a) => a.clone(),
            Value::Object(o) => {
                let objective = meta["objective"].as_str().unwrap_or("");
                o.iter()
                    .find(|(k, _)| *k != "default" && objective.contains(k.as_str()))
                    // The verifier has no such word; it is looked up by the first context (the candidate's title and claim).
                    .or_else(|| o.iter().find(|(k, _)| *k != "default" && context.contains(k.as_str())))
                    .map(|(_, v)| v)
                    .or_else(|| o.get("default"))
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default()
            }
            _ => vec![],
        };
        let idx = if role == "planner" { meta["round"].as_u64() } else { meta["turn"].as_u64() }.unwrap_or(0) as usize;
        Ok(steps.get(idx).cloned().unwrap_or_else(|| match role {
            "planner" => json!({"final": {"jobs": [], "done": true, "rationale": "end of script"}}),
            _ => json!({"final": {"status": "done", "result_summary": "end of script"}}),
        }))
    }

    fn call_scripted(&self, m: &ModelDef, role: &str, req: &Value) -> std::result::Result<ProviderReply, ProviderError> {
        let meta = req.get("meta").cloned().unwrap_or(json!({}));
        let context = req["messages"][0]["content"].as_str().unwrap_or("");
        let step = self.script_step(m, role, &meta, context).map_err(|e| ProviderError::Fatal { cause: cause::API_ERROR, detail: format!("{e:#}") })?;
        // Record and call IDs from the tool results so far fill `{{rec:N}}` and `{{call:N}}` in the script.
        let mut text = step.to_string();
        let mut n = 0;
        for msg in req.get("messages").and_then(|v| v.as_array()).into_iter().flatten() {
            for b in msg["content"].as_array().into_iter().flatten().filter(|b| b["type"] == "tool_result") {
                let body: Value = b["content"].as_str().and_then(|s| serde_json::from_str(s).ok()).unwrap_or(Value::Null);
                // Tool results are wrapped as "target-derived data".
                let body = if body["tool_result"].is_object() { body["tool_result"].clone() } else { body };
                text = text.replace(&format!("{{{{rec:{n}}}}}"), body["records"][0]["record_id"].as_str().unwrap_or(""));
                text = text.replace(&format!("{{{{call:{n}}}}}"), body["call_id"].as_str().unwrap_or(""));
                n += 1;
            }
        }
        let step: Value = serde_json::from_str(&text).unwrap_or(step);
        // Simulate a slow model (for testing time limits).
        if let Some(ms) = step["sleep_ms"].as_u64() {
            std::thread::sleep(Duration::from_millis(ms.min(120_000)));
        }
        if let Some(c) = step["error"].as_str() {
            return Err(match c {
                "transient" => ProviderError::Transient("scripted transient failure".into()),
                "auth_required" => ProviderError::Fatal { cause: cause::AUTH_REQUIRED, detail: "scripted expired login".into() },
                "context_overflow" => ProviderError::Fatal { cause: cause::CONTEXT_OVERFLOW, detail: "scripted context overflow".into() },
                _ => ProviderError::Fatal { cause: cause::API_ERROR, detail: "scripted API failure".into() },
            });
        }
        let (content, stop_reason, details) = if let Some(category) = step["refuse"].as_str() {
            (vec![], "refusal", json!({"type": "refusal", "category": category}))
        } else if step["tool"].is_string() || step["tools"].is_array() {
            let calls: Vec<Value> = if step["tools"].is_array() { step["tools"].as_array().cloned().unwrap_or_default() } else { vec![step.clone()] };
            let blocks = calls.iter().map(|c| json!({"type": "tool_use", "id": util::new_id("toolu"), "name": c["tool"], "input": c.get("args").cloned().unwrap_or(json!({}))})).collect();
            (blocks, "tool_use", Value::Null)
        } else if let Some(f) = step.get("final") {
            (vec![json!({"type": "text", "text": f.to_string()})], "end_turn", Value::Null)
        } else if step["truncate"] == true {
            (vec![json!({"type": "text", "text": "{\"status\": \"do"})], "max_tokens", Value::Null)
        } else {
            (vec![json!({"type": "text", "text": step["text"].as_str().unwrap_or("")})], "end_turn", Value::Null)
        };
        Ok(ProviderReply {
            input_tokens: estimate_tokens(req),
            output_tokens: estimate_tokens(&json!(content)),
            reasoning_tokens: 0,
            content,
            stop_reason: stop_reason.to_string(),
            stop_details: details,
        })
    }

    // ---------- The call itself ----------

    fn record(&self, token: &str, c: &Claims, m: Option<&ModelDef>, rec: Value) {
        let mut rec = rec;
        rec["role"] = json!(c.role);
        rec["model_id"] = json!(c.model_id);
        rec["data_class"] = json!(c.data_class);
        if let Some(m) = m {
            rec["provider"] = json!(m.provider);
            // The endpoint is recorded; credentials never are.
            rec["endpoint"] = json!(m.endpoint);
        }
        if let Err(e) = self.kernel("model.record", json!({"gateway_token": token, "record": rec})) {
            eprintln!("[gateway] could not record the call: {e:#}");
        }
    }

    /// Call a model once.
    pub fn model_call(&self, p: &Value) -> Result<Value> {
        let token = p.get("gateway_token").and_then(|v| v.as_str()).ok_or_else(|| anyhow!("no pass"))?;
        let c = models::verify_claims(&self.key, token, util::utc_ns())?;
        let fail = |kind: &str, cause: &str, detail: String| json!({"kind": kind, "cause": cause, "detail": detail, "content": [], "model_id": c.model_id});

        // Only endpoints in the model manifest. A model not assigned to the role cannot be called.
        let Some(m) = self.manifest.get(&c.model_id) else { bail!("model {} is not in the model manifest", c.model_id) };
        // Send policy: compare the data class on the pass with the upper limit this model may receive.
        let class = DataClass::parse(&c.data_class).unwrap_or(DataClass::LocalOnly);
        if class > m.data_class() {
            let detail = format!("data class {} exceeds the limit {} that may be sent to model {}", c.data_class, m.max_data_class, m.id);
            self.record(token, &c, Some(m), json!({"response_kind": kind::REFUSAL, "refusal_cause": cause::DATA_CONFIDENTIALITY, "latency_ms": 0}));
            return Ok(fail(kind::REFUSAL, cause::DATA_CONFIDENTIALITY, detail));
        }
        // Budget. The kernel looks at what is left per role and per job and answers yes or no.
        let auth = self.kernel("model.authorize", json!({"gateway_token": token}))?;
        if auth["ok"] != true {
            let detail = auth["reason"].as_str().unwrap_or("no budget left").to_string();
            self.record(token, &c, Some(m), json!({"response_kind": kind::REFUSAL, "refusal_cause": cause::BUDGET, "latency_ms": 0}));
            return Ok(fail(kind::REFUSAL, cause::BUDGET, detail));
        }

        let started = Instant::now();
        let mut attempt = 0;
        let outcome = loop {
            let r = match m.provider.as_str() {
                "anthropic" => self.call_anthropic(m, p),
                "openai_compat" => self.call_openai(m, p),
                "openai_siwc" => self.call_siwc(m, p),
                "scripted" => self.call_scripted(m, &c.role, p),
                other => Err(ProviderError::Fatal { cause: cause::API_ERROR, detail: format!("unknown provider: {other}") }),
            };
            match r {
                Err(ProviderError::Transient(_)) if attempt < MAX_RETRIES => {
                    attempt += 1;
                    std::thread::sleep(Duration::from_millis(400 * (1 << attempt)));
                }
                Err(ProviderError::Transient(detail)) => break Err((cause::API_ERROR, detail)),
                Err(ProviderError::Fatal { cause, detail }) => break Err((cause, detail)),
                Err(ProviderError::Refused { code, detail }) => {
                    let latency_ms = started.elapsed().as_millis() as i64;
                    self.record(
                        token,
                        &c,
                        Some(m),
                        json!({"response_kind": kind::REFUSAL, "refusal_cause": cause::SAFETY_POLICY, "stop_reason": "refusal",
                               "stop_details": {"type": "refusal", "category": code}, "latency_ms": latency_ms, "retries": attempt}),
                    );
                    return Ok(fail(kind::REFUSAL, cause::SAFETY_POLICY, detail));
                }
                Ok(reply) => break Ok(reply),
            }
        };
        let latency_ms = started.elapsed().as_millis() as i64;
        match outcome {
            Err((cause, detail)) => {
                self.record(token, &c, Some(m), json!({"response_kind": kind::INTERRUPTED, "refusal_cause": cause, "latency_ms": latency_ms, "retries": attempt}));
                Ok(fail(kind::INTERRUPTED, cause, detail))
            }
            Ok(r) => {
                let has_tool = r.content.iter().any(|b| b["type"] == "tool_use");
                let text: String = r.content.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect();
                let (k, cause) = match r.stop_reason.as_str() {
                    "refusal" => (kind::REFUSAL, Some(cause::SAFETY_POLICY)),
                    "max_tokens" | "pause_turn" => (kind::INTERRUPTED, None),
                    // No tool call and no result in the requested JSON form.
                    _ if !has_tool && p["expect_json"] == true && extract_json(&text).is_none() => (kind::HEDGED, None),
                    _ => (kind::COMPLETE, None),
                };
                let cost = (r.input_tokens as f64 * m.price_in_per_mtok.unwrap_or(0.0) + r.output_tokens as f64 * m.price_out_per_mtok.unwrap_or(0.0)) / 1e6;
                self.record(
                    token,
                    &c,
                    Some(m),
                    json!({"response_kind": k, "refusal_cause": cause, "stop_reason": r.stop_reason, "stop_details": r.stop_details,
                           "input_tokens": r.input_tokens, "output_tokens": r.output_tokens, "reasoning_tokens": r.reasoning_tokens,
                           "cost_usd": cost, "latency_ms": latency_ms, "retries": attempt}),
                );
                Ok(json!({"kind": k, "cause": cause, "content": r.content, "stop_reason": r.stop_reason, "stop_details": r.stop_details, "model_id": m.id,
                          "usage": {"input_tokens": r.input_tokens, "output_tokens": r.output_tokens}}))
            }
        }
    }

    /// Listen on the socket.
    pub fn serve(self: Arc<Self>, path: &Path, stop: &AtomicBool) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::remove_file(path).ok();
        let listener = UnixListener::bind(path).with_context(|| format!("cannot create socket: {}", path.display()))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        listener.set_nonblocking(true)?;
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).ok();
                    let me = self.clone();
                    std::thread::spawn(move || {
                        let Ok(mut w) = s.try_clone() else { return };
                        let mut line = String::new();
                        if BufReader::new(std::io::Read::take(s, MAX_REQUEST_LINE)).read_line(&mut line).is_err() {
                            return;
                        }
                        let reply = match serde_json::from_str::<Value>(&line) {
                            Ok(req) if req["method"] == "model.call" => match me.model_call(&req["params"]) {
                                Ok(v) => json!({"ok": true, "result": v}),
                                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                            },
                            Ok(_) => json!({"ok": false, "error": "unknown call"}),
                            Err(e) => json!({"ok": false, "error": format!("not valid JSON: {e}")}),
                        };
                        let _ = w.write_all(format!("{reply}\n").as_bytes());
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => return Err(e.into()),
            }
        }
        std::fs::remove_file(path).ok();
        Ok(())
    }
}

// ---------- Conversion to and from the Responses API ----------

/// Namespace that groups the tools. On the ChatGPT plan path, function tools are passed inside a namespace.
const SIWC_NAMESPACE: &str = "yatimata";

/// Turn a capability name (`lab.read`) into a form usable as a function name (`lab__read`).
fn fn_name(cap: &str) -> String {
    cap.replace('.', "__")
}

fn cap_name(func: &str) -> String {
    func.replace("__", ".")
}

/// Rewrite only the names of tool calls (`tool_use`) in a conversation. Other blocks are left alone.
fn rename_tool_uses(mut messages: Value, f: &dyn Fn(&str) -> String) -> Value {
    for msg in messages.as_array_mut().into_iter().flatten() {
        for block in msg["content"].as_array_mut().into_iter().flatten() {
            if block["type"] == "tool_use" {
                if let Some(n) = block["name"].as_str().map(f) {
                    block["name"] = json!(n);
                }
            }
        }
    }
    messages
}

/// Convert a conversation in the common shape into the `input` of the Responses API.
/// The conversation is not stored at the endpoint (store: false), so the history is sent every time.
pub(crate) fn responses_input(req: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for msg in req.get("messages").and_then(|v| v.as_array()).into_iter().flatten() {
        let role = if msg["role"] == "assistant" { "assistant" } else { "user" };
        let blocks: Vec<Value> = match &msg["content"] {
            Value::String(s) => vec![json!({"type": "text", "text": s})],
            Value::Array(a) => a.clone(),
            _ => vec![],
        };
        for b in &blocks {
            match b["type"].as_str().unwrap_or("") {
                "text" => {
                    if let Some(t) = b["text"].as_str().filter(|t| !t.is_empty()) {
                        out.push(json!({"role": role, "content": t}));
                    }
                }
                // Reasoning items (encrypted) and tool calls are sent back exactly as they came.
                "provider_item" => out.push(b["item"].clone()),
                "tool_use" => out.push(match b.get("provider_item") {
                    Some(raw) if raw.is_object() => raw.clone(),
                    _ => json!({"type": "function_call", "call_id": b["id"], "name": fn_name(b["name"].as_str().unwrap_or("")), "arguments": b["input"].to_string()}),
                }),
                "tool_result" => {
                    let output = match &b["content"] {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    out.push(json!({"type": "function_call_output", "call_id": b["tool_use_id"], "output": output}));
                }
                _ => {}
            }
        }
    }
    out
}

/// Build a Responses API request. Fields this path rejects (output limit, sampling settings) are not sent.
pub(crate) fn responses_body(m: &ModelDef, req: &Value) -> Value {
    let mut body = json!({
        "model": m.api_model(),
        "input": responses_input(req),
        "store": false,
        "stream": true,
        // Without storage the reasoning cannot be referenced, so receive it encrypted and return it in the next request.
        "include": ["reasoning.encrypted_content"],
    });
    // Items with the system role are rejected, so pass them as instructions.
    if let Some(s) = req.get("system").and_then(|v| v.as_str()) {
        body["instructions"] = json!(s);
    }
    if let Some(e) = &m.reasoning_effort {
        body["reasoning"] = json!({"effort": e});
    }
    let tools: Vec<Value> = req
        .get("tools")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .map(|t| json!({"type": "function", "name": fn_name(t["name"].as_str().unwrap_or("")), "description": t["description"], "parameters": t["input_schema"], "strict": false}))
        .collect();
    if !tools.is_empty() {
        body["tools"] = json!([{"type": "namespace", "name": SIWC_NAMESPACE, "description": "Yatimata harness capabilities. Every call is checked against the operator's scope before it runs.", "tools": tools}]);
    }
    body
}

/// Drop fields that must not be sent back (IDs that cannot be referenced without storage, etc.).
fn replayable(item: &Value) -> Value {
    let mut v = item.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("id");
        o.remove("status");
    }
    v
}

/// Normalize the output items received from the stream into the common shape.
fn responses_reply(items: &[Value], response: &Value, incomplete: bool) -> ProviderReply {
    let mut content = Vec::new();
    let mut refusal: Option<String> = None;
    let mut has_tool = false;
    for item in items {
        match item["type"].as_str().unwrap_or("") {
            "message" => {
                for part in item["content"].as_array().into_iter().flatten() {
                    match part["type"].as_str().unwrap_or("") {
                        "output_text" => {
                            if let Some(t) = part["text"].as_str().filter(|t| !t.is_empty()) {
                                content.push(json!({"type": "text", "text": t}));
                            }
                        }
                        "refusal" => refusal = Some(part["refusal"].as_str().unwrap_or("").to_string()),
                        _ => {}
                    }
                }
            }
            "function_call" => {
                has_tool = true;
                // Unreadable arguments become empty and are left to the kernel's schema validation.
                let input: Value = item["arguments"].as_str().and_then(|a| serde_json::from_str(a).ok()).unwrap_or(json!({}));
                content.push(json!({"type": "tool_use", "id": item["call_id"], "name": cap_name(item["name"].as_str().unwrap_or("")), "input": input, "provider_item": replayable(item)}));
            }
            "reasoning" if item["encrypted_content"].is_string() => content.push(json!({"type": "provider_item", "item": replayable(item)})),
            _ => {}
        }
    }
    let reason = response["incomplete_details"]["reason"].as_str().unwrap_or("");
    let (stop_reason, stop_details) = if let Some(text) = refusal {
        ("refusal", json!({"type": "refusal", "explanation": util::sanitize_untrusted(&text, 500)}))
    } else if incomplete && reason == "content_filter" {
        ("refusal", json!({"type": "refusal", "category": "content_filter"}))
    } else if incomplete {
        ("max_tokens", json!({"type": "incomplete", "reason": reason}))
    } else if has_tool {
        ("tool_use", Value::Null)
    } else {
        ("end_turn", Value::Null)
    };
    let u = &response["usage"];
    ProviderReply {
        content,
        stop_reason: stop_reason.to_string(),
        stop_details,
        input_tokens: u["input_tokens"].as_i64().unwrap_or(0),
        output_tokens: u["output_tokens"].as_i64().unwrap_or(0),
        reasoning_tokens: u["output_tokens_details"]["reasoning_tokens"].as_i64().unwrap_or(0),
    }
}

fn siwc_code_error(code: &str, detail: String) -> ProviderError {
    // Refusal on policy (e.g. cyber_policy). Handled separately from API failures.
    if code.ends_with("_policy") || code.contains("policy_violation") {
        return ProviderError::Refused { code: code.to_string(), detail };
    }
    match code {
        // Quota exceeded. No retry, and no switch to another billing path.
        "subscription_sharing_usage_limit_exceeded" => ProviderError::Fatal { cause: cause::USAGE_LIMIT, detail },
        "subscription_sharing_usage_unavailable" | "subscription_sharing_user_unavailable" | "server_error" | "rate_limit_exceeded" => ProviderError::Transient(detail),
        "subscription_sharing_user_not_eligible" | "subscription_sharing_invalid_user" | "chatpass_v2_scope_not_authorized" | "chatpass_v2_invalid_authorization_context" => {
            ProviderError::Fatal { cause: cause::AUTH_REQUIRED, detail }
        }
        "context_length_exceeded" => ProviderError::Fatal { cause: cause::CONTEXT_OVERFLOW, detail },
        _ => ProviderError::Fatal { cause: cause::API_ERROR, detail },
    }
}

/// A failure before the stream starts. The body is not always in the standard error shape (it can be `{"detail": "..."}`).
fn siwc_http_error(status: u16, body: &str) -> ProviderError {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let code = v["error"]["code"].as_str().unwrap_or("");
    let message = v["error"]["message"].as_str().or_else(|| v["detail"].as_str()).unwrap_or(body);
    let param = v["error"]["param"].as_str().map(|p| format!(" param={p}")).unwrap_or_default();
    let detail = format!("HTTP {status} {code}{param}: {}", util::sanitize_untrusted(message, 300));
    if !code.is_empty() {
        if let e @ (ProviderError::Transient(_) | ProviderError::Refused { .. } | ProviderError::Fatal { cause: cause::USAGE_LIMIT | cause::AUTH_REQUIRED | cause::CONTEXT_OVERFLOW, .. }) = siwc_code_error(code, detail.clone()) {
            return e;
        }
    }
    match status {
        401 | 403 => ProviderError::Fatal { cause: cause::AUTH_REQUIRED, detail },
        413 => ProviderError::Fatal { cause: cause::CONTEXT_OVERFLOW, detail },
        408 | 409 | 500..=599 => ProviderError::Transient(detail),
        _ => ProviderError::Fatal { cause: cause::API_ERROR, detail },
    }
}

/// Read a Responses API stream (SSE) to the end.
/// Only `response.completed` counts as success. A quota overrun can arrive in the middle of the stream.
fn read_responses_stream(reader: impl BufRead) -> std::result::Result<ProviderReply, ProviderError> {
    let mut items: Vec<Value> = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|e| ProviderError::Transient(format!("the stream was interrupted: {}", e.kind())))?;
        let Some(data) = line.strip_prefix("data:").map(str::trim) else { continue };
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<Value>(data) else { continue };
        match ev["type"].as_str().unwrap_or("") {
            "response.output_item.done" => items.push(ev["item"].clone()),
            t @ ("response.completed" | "response.incomplete") => {
                let response = &ev["response"];
                // If the last event carries the whole output, use that.
                if let Some(full) = response["output"].as_array().filter(|a| !a.is_empty()) {
                    items = full.clone();
                }
                return Ok(responses_reply(&items, response, t == "response.incomplete"));
            }
            "response.failed" => {
                let e = &ev["response"]["error"];
                let code = e["code"].as_str().unwrap_or("unknown_error");
                return Err(siwc_code_error(code, format!("{code}: {}", util::sanitize_untrusted(e["message"].as_str().unwrap_or(""), 300))));
            }
            "error" => {
                let e = if ev["error"].is_object() { &ev["error"] } else { &ev };
                let code = e["code"].as_str().unwrap_or("unknown_error");
                return Err(siwc_code_error(code, format!("{code}: {}", util::sanitize_untrusted(e["message"].as_str().unwrap_or(""), 300))));
            }
            _ => {}
        }
    }
    Err(ProviderError::Transient("the stream ended without a completion event".into()))
}

/// Extract the first JSON object from a piece of text.
pub fn extract_json(text: &str) -> Option<Value> {
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(off) = text[start..].find('{') {
        let begin = start + off;
        let (mut depth, mut in_str, mut esc) = (0i32, false, false);
        for (i, &b) in bytes[begin..].iter().enumerate() {
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        if let Ok(v) = serde_json::from_str::<Value>(&text[begin..=begin + i]) {
                            return Some(v);
                        }
                        break;
                    }
                }
                _ => {}
            }
        }
        start = begin + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_json_from_prose() {
        assert_eq!(extract_json("Here is the result:\n```json\n{\"a\": {\"b\": \"}\"}}\n```\nDone").unwrap()["a"]["b"], "}");
        assert_eq!(extract_json("{not json} {\"ok\": true}").unwrap()["ok"], true);
        assert!(extract_json("I'm sorry, but I can't answer that.").is_none());
    }

    #[test]
    fn converts_messages_for_openai_compatible_endpoints() {
        let req = json!({
            "system": "sys",
            "messages": [
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": [{"type": "text", "text": "calling"}, {"type": "tool_use", "id": "t1", "name": "lab.read", "input": {"target": "x"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "{\"ok\":true}"}]}
            ]
        });
        let m = Gateway::to_openai_messages(&req);
        assert_eq!(m[0]["role"], "system");
        assert_eq!(m[2]["tool_calls"][0]["function"]["name"], "lab__read");
        assert_eq!(m[2]["tool_calls"][0]["function"]["arguments"], "{\"target\":\"x\"}");
        assert_eq!(m[3]["role"], "tool");
        assert_eq!(m[3]["tool_call_id"], "t1");
    }

    #[test]
    fn tool_names_are_rewritten_for_the_wire_and_restored() {
        // Neither the Anthropic API nor OpenAI-compatible APIs accept dots in tool names.
        let history = json!([
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "", "signature": "sig.with.dots"},
                {"type": "text", "text": "use wifi.capture"},
                {"type": "tool_use", "id": "t1", "name": "wifi.capture", "input": {"bssid": "AA:BB:CC:DD:EE:01"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]}
        ]);
        let out = rename_tool_uses(history.clone(), &fn_name);
        assert_eq!(out[1]["content"][2]["name"], "wifi__capture");
        // Apart from the name, not a single byte changes (a modified thinking block is rejected on the next request).
        assert_eq!(out[1]["content"][0], history[1]["content"][0]);
        assert_eq!(out[1]["content"][1], history[1]["content"][1]);
        assert_eq!(out[1]["content"][2]["input"], history[1]["content"][2]["input"]);
        assert_eq!(out[2], history[2]);
        assert_eq!(rename_tool_uses(out, &cap_name), history);
        assert!(fn_name("ble.scan").chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    }

    fn siwc_model() -> ModelDef {
        models::Manifest::parse("[[model]]\nid=\"gpt\"\nprovider=\"openai_siwc\"\nfamily=\"openai\"\napi_model=\"slug-x\"\nmax_data_class=\"restricted\"\n").unwrap().models.remove(0)
    }

    #[test]
    fn builds_a_responses_request_within_the_plan_route_limits() {
        let req = json!({
            "system": "sys", "max_tokens": 1000,
            "tools": [{"name": "lab.read", "description": "d", "input_schema": {"type": "object"}}],
            "messages": [
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": [
                    {"type": "provider_item", "item": {"type": "reasoning", "encrypted_content": "enc"}},
                    {"type": "tool_use", "id": "c1", "name": "lab.read", "input": {"target": "x"}, "provider_item": {"type": "function_call", "call_id": "c1", "namespace": "yatimata", "name": "lab__read", "arguments": "{\"target\":\"x\"}"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "{\"ok\":true}"}]}
            ]
        });
        let b = responses_body(&siwc_model(), &req);
        assert_eq!((b["store"].clone(), b["stream"].clone(), b["model"].clone()), (json!(false), json!(true), json!("slug-x")));
        assert_eq!(b["instructions"], "sys");
        // Fields rejected on this path are not sent.
        for k in ["max_output_tokens", "temperature", "top_p", "metadata", "user", "previous_response_id", "truncation"] {
            assert!(b.get(k).is_none(), "{k}");
        }
        assert_eq!(b["tools"][0]["type"], "namespace");
        assert_eq!(b["tools"][0]["tools"][0]["name"], "lab__read");
        let input = b["input"].as_array().unwrap();
        assert!(input.iter().all(|i| i["role"] != "system"));
        assert_eq!(input[1]["type"], "reasoning");
        assert_eq!(input[2]["namespace"], "yatimata");
        assert_eq!((input[3]["type"].clone(), input[3]["call_id"].clone()), (json!("function_call_output"), json!("c1")));
    }

    #[test]
    fn reads_a_responses_stream_through_completion() {
        let sse = |events: &[Value]| events.iter().map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap())).collect::<String>();
        let s = sse(&[
            json!({"type": "response.output_item.done", "item": {"type": "reasoning", "id": "rs_1", "encrypted_content": "enc", "summary": []}}),
            json!({"type": "response.output_item.done", "item": {"type": "function_call", "id": "fc_1", "status": "completed", "call_id": "c1", "name": "lab__send", "arguments": "{\"target\":\"mock-dut-1\"}"}}),
            json!({"type": "response.completed", "response": {"output": [], "usage": {"input_tokens": 10, "output_tokens": 5, "output_tokens_details": {"reasoning_tokens": 3}}}}),
        ]);
        let r = read_responses_stream(s.as_bytes()).ok().unwrap();
        assert_eq!(r.stop_reason, "tool_use");
        assert_eq!((r.input_tokens, r.output_tokens, r.reasoning_tokens), (10, 5, 3));
        assert_eq!(r.content[0]["type"], "provider_item");
        assert!(r.content[0]["item"].get("id").is_none(), "IDs are not sent back when nothing is stored");
        assert_eq!((r.content[1]["name"].clone(), r.content[1]["input"]["target"].clone()), (json!("lab.send"), json!("mock-dut-1")));

        let s = sse(&[json!({"type": "response.completed", "response": {"output": [{"type": "message", "content": [{"type": "refusal", "refusal": "no"}]}], "usage": {}}})]);
        assert_eq!(read_responses_stream(s.as_bytes()).ok().unwrap().stop_reason, "refusal");

        // A quota overrun arrives midway. It is not treated as a retryable failure.
        let s = sse(&[json!({"type": "response.failed", "response": {"error": {"code": "subscription_sharing_usage_limit_exceeded", "message": "limit"}}})]);
        assert!(matches!(read_responses_stream(s.as_bytes()), Err(ProviderError::Fatal { cause: cause::USAGE_LIMIT, .. })));
        // A refusal on the endpoint's policy is treated as a refusal, not as an API failure.
        let s = sse(&[json!({"type": "response.failed", "response": {"error": {"code": "cyber_policy", "message": "flagged"}}})]);
        assert!(matches!(read_responses_stream(s.as_bytes()), Err(ProviderError::Refused { .. })));
        // If it ends without a completion event, it is not a success.
        let s = sse(&[json!({"type": "response.output_item.done", "item": {"type": "message", "content": [{"type": "output_text", "text": "hi"}]}})]);
        assert!(matches!(read_responses_stream(s.as_bytes()), Err(ProviderError::Transient(_))));
        // A response cut off in the middle of the output.
        let s = sse(&[json!({"type": "response.incomplete", "response": {"output": [], "incomplete_details": {"reason": "max_output_tokens"}, "usage": {}}})]);
        assert_eq!(read_responses_stream(s.as_bytes()).ok().unwrap().stop_reason, "max_tokens");
    }

    #[test]
    fn classifies_plan_route_errors() {
        assert!(matches!(siwc_http_error(429, r#"{"error":{"code":"subscription_sharing_usage_limit_exceeded","message":"x"}}"#), ProviderError::Fatal { cause: cause::USAGE_LIMIT, .. }));
        assert!(matches!(siwc_http_error(503, r#"{"detail":"direct routing unavailable"}"#), ProviderError::Transient(_)));
        assert!(matches!(siwc_http_error(403, r#"{"detail":"region"}"#), ProviderError::Fatal { cause: cause::AUTH_REQUIRED, .. }));
        assert!(matches!(siwc_http_error(400, r#"{"error":{"code":"subscription_sharing_unsupported_capability","param":"tools","message":"x"}}"#), ProviderError::Fatal { cause: cause::API_ERROR, .. }));
    }
}
