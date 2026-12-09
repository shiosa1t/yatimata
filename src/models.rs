//! Model manifest (models.toml) and the pass for the Model Gateway.
//!
//! The mapping from roles to models is configuration, not code. Model IDs, connection method, context length
//! and prices form the experiment's manifest, whose hash is recorded with each run.
//! The kernel signs a pass per job and hands it to the worker. It carries the role, the data class and the model
//! to use; if the worker alters it, the signature check fails. API keys are never given to the worker.

use crate::effect::DataClass;
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelDef {
    pub id: String,
    /// `anthropic` / `openai_compat` / `openai_siwc` (ChatGPT plan quota) / `scripted`
    pub provider: String,
    /// Model family. The verifier gets a different family from the finder.
    pub family: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Model name passed to the API. Defaults to id.
    #[serde(default)]
    pub api_model: Option<String>,
    /// Name of the environment variable holding the credential. Only the Gateway process reads it.
    #[serde(default)]
    pub auth_env: Option<String>,
    /// File holding the credential. Used when an external mechanism refreshes a short-lived token. Re-read on every call.
    #[serde(default)]
    pub auth_file: Option<String>,
    /// How the credential is sent: `x-api-key` (default) or `bearer`.
    #[serde(default)]
    pub auth_scheme: Option<String>,
    /// Highest data class that may be sent to this model.
    pub max_data_class: String,
    #[serde(default)]
    pub context_tokens: Option<u64>,
    #[serde(default)]
    pub max_output_tokens: Option<u64>,
    /// Price (US dollars per million tokens).
    #[serde(default)]
    pub price_in_per_mtok: Option<f64>,
    #[serde(default)]
    pub price_out_per_mtok: Option<f64>,
    /// Reasoning effort (for `openai_siwc`; defaults to the model's default).
    #[serde(default)]
    pub reasoning_effort: Option<String>,
    /// Script file for `scripted`.
    #[serde(default)]
    pub script: Option<String>,
    /// Whether it may be used unattended. Set to false for endpoints without an official non-interactive login.
    #[serde(default = "yes")]
    pub unattended: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RolesFile {
    #[serde(default)]
    planner: Vec<String>,
    #[serde(default)]
    worker: Vec<String>,
    #[serde(default)]
    verifier: Vec<String>,
    #[serde(default)]
    summarizer: Vec<String>,
    /// The screen assistant. It only reads records and moves the screen; it never touches devices.
    #[serde(default)]
    assistant: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    #[serde(default)]
    roles: RolesFile,
    #[serde(default)]
    model: Vec<ModelDef>,
}

#[derive(Debug, Clone, Default)]
pub struct Manifest {
    pub sha256: String,
    pub planner: Vec<String>,
    pub worker: Vec<String>,
    pub verifier: Vec<String>,
    pub summarizer: Vec<String>,
    pub assistant: Vec<String>,
    pub models: Vec<ModelDef>,
}

impl ModelDef {
    pub fn data_class(&self) -> DataClass {
        DataClass::parse(&self.max_data_class).unwrap_or(DataClass::Public)
    }
    pub fn api_model(&self) -> &str {
        self.api_model.as_deref().unwrap_or(&self.id)
    }
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Manifest> {
        if !path.exists() {
            return Ok(Manifest { sha256: util::sha256_hex(b""), ..Default::default() });
        }
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read the model manifest: {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Manifest> {
        let f: ManifestFile = toml::from_str(text).context("malformed model manifest")?;
        for m in &f.model {
            if !crate::scope::is_plain_id(&m.id) {
                bail!("model id contains characters that are not allowed: {:?}", m.id);
            }
            if DataClass::parse(&m.max_data_class).is_none() {
                bail!("invalid max_data_class for model {}", m.id);
            }
            match m.provider.as_str() {
                "anthropic" | "openai_compat" => {
                    let ep = m.endpoint.as_deref().ok_or_else(|| anyhow!("model {} has no endpoint", m.id))?;
                    // Except for models that receive local_only data, only encrypted connections are allowed.
                    let local = ep.starts_with("http://127.0.0.1") || ep.starts_with("http://localhost") || ep.starts_with("http://[::1]");
                    if !ep.starts_with("https://") && !local {
                        bail!("the endpoint of model {} must be https or this host itself", m.id);
                    }
                }
                "openai_siwc" => {
                    // The endpoint is fixed. Only the public Responses API can be called on the ChatGPT plan quota.
                    if m.endpoint.as_deref().map(|e| e != crate::siwc::RESPONSES_URL).unwrap_or(false) {
                        bail!("the endpoint of model {} must be {} (it may be omitted)", m.id, crate::siwc::RESPONSES_URL);
                    }
                }
                "scripted" => {
                    if m.script.is_none() {
                        bail!("model {} has no script", m.id);
                    }
                }
                other => bail!("invalid provider for model {}: {other:?}", m.id),
            }
        }
        // The family is the label that keeps the verifier on a different model from the finder.
        // If the same model at the same endpoint could claim another family, it would pass as an "independent verifier".
        for (i, a) in f.model.iter().enumerate() {
            for b in &f.model[i + 1..] {
                if a.provider == b.provider && a.endpoint == b.endpoint && a.api_model() == b.api_model() && a.family != b.family {
                    bail!(
                        "models {} and {} are the same model at the same endpoint ({}) but claim different families ({} / {}). The same model must have the same family",
                        a.id,
                        b.id,
                        a.api_model(),
                        a.family,
                        b.family
                    );
                }
            }
        }
        let known = |ids: &[String], role: &str| -> Result<()> {
            for id in ids {
                if !f.model.iter().any(|m| m.id == *id) {
                    bail!("role {role} is assigned an undefined model {id}");
                }
            }
            Ok(())
        };
        known(&f.roles.planner, "planner")?;
        known(&f.roles.worker, "worker")?;
        known(&f.roles.verifier, "verifier")?;
        known(&f.roles.summarizer, "summarizer")?;
        known(&f.roles.assistant, "assistant")?;
        Ok(Manifest {
            sha256: util::sha256_hex(text.as_bytes()),
            planner: f.roles.planner,
            worker: f.roles.worker,
            verifier: f.roles.verifier,
            summarizer: f.roles.summarizer,
            assistant: f.roles.assistant,
            models: f.model,
        })
    }

    pub fn get(&self, id: &str) -> Option<&ModelDef> {
        self.models.iter().find(|m| m.id == id)
    }

    fn candidates(&self, role: &str) -> &[String] {
        match role {
            "planner" => &self.planner,
            "worker" => &self.worker,
            "verifier" => &self.verifier,
            "summarizer" => &self.summarizer,
            "assistant" => &self.assistant,
            _ => &[],
        }
    }

    /// Pick the model for a role. Models that may not receive the data class are excluded (local_only only goes
    /// to local models), as are models of `exclude_family` (keeps the verifier on a different family from the finder).
    /// With several candidates, `key` spreads the choice (splits the worker half and half between two models).
    pub fn pick(&self, role: &str, key: &str, class: DataClass, exclude_family: Option<&str>) -> Option<&ModelDef> {
        let ok: Vec<&ModelDef> = self
            .candidates(role)
            .iter()
            .filter_map(|id| self.get(id))
            .filter(|m| class <= m.data_class())
            .filter(|m| exclude_family.map(|f| f != m.family).unwrap_or(true))
            .collect();
        if ok.is_empty() {
            return None;
        }
        let h = util::sha256_hex(key.as_bytes());
        let idx = usize::from_str_radix(&h[..8], 16).unwrap_or(0) % ok.len();
        Some(ok[idx])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Claims {
    pub run_id: String,
    pub job_id: Option<String>,
    pub role: String,
    pub data_class: String,
    pub model_id: String,
    /// Expiry (UTC nanoseconds).
    pub exp_utc_ns: i64,
    pub nonce: String,
}

type HmacSha256 = Hmac<Sha256>;

fn mac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

/// Read the key shared by the kernel and the Gateway. Create it if missing (readable by the owner only).
pub fn load_or_create_key(path: &Path) -> Result<Vec<u8>> {
    if let Ok(s) = std::fs::read_to_string(path) {
        return hex::decode(s.trim()).map_err(|_| anyhow!("the Gateway key is corrupt"));
    }
    use std::os::unix::fs::OpenOptionsExt;
    let key = util::new_token();
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).with_context(|| format!("cannot create the Gateway key: {}", path.display()))?;
    std::io::Write::write_all(&mut f, key.as_bytes())?;
    Ok(hex::decode(key)?)
}

pub fn sign_claims(key: &[u8], c: &Claims) -> String {
    let body = hex::encode(serde_json::to_vec(c).expect("a pass serializes to JSON"));
    format!("{body}.{}", hex::encode(mac(key, body.as_bytes())))
}

pub fn verify_claims(key: &[u8], token: &str, now_utc_ns: i64) -> Result<Claims> {
    let (body, sig) = token.split_once('.').ok_or_else(|| anyhow!("malformed pass"))?;
    let sig = hex::decode(sig).map_err(|_| anyhow!("malformed pass signature"))?;
    if !util::ct_eq(&mac(key, body.as_bytes()), &sig) {
        bail!("pass signature mismatch");
    }
    let c: Claims = serde_json::from_slice(&hex::decode(body)?).context("cannot read the pass")?;
    if now_utc_ns >= c.exp_utc_ns {
        bail!("the pass has expired");
    }
    Ok(c)
}

/// Proof attached to reports from the Gateway to the kernel. Only a process that knows the key can produce it.
pub fn proof(key: &[u8], method: &str, body: &serde_json::Value) -> String {
    hex::encode(mac(key, format!("{method}|{body}").as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[roles]
planner = ["plan-a"]
worker = ["work-a", "work-b"]
verifier = ["work-b", "ver-c"]

[[model]]
id = "plan-a"
provider = "scripted"
family = "fam-a"
script = "s.json"
max_data_class = "restricted"

[[model]]
id = "work-a"
provider = "scripted"
family = "fam-a"
script = "s.json"
max_data_class = "restricted"

[[model]]
id = "work-b"
provider = "scripted"
family = "fam-b"
script = "s.json"
max_data_class = "public"

[[model]]
id = "ver-c"
provider = "scripted"
family = "fam-c"
script = "s.json"
max_data_class = "local_only"
"#;

    #[test]
    fn picks_by_class_and_family() {
        let m = Manifest::parse(SAMPLE).unwrap();
        // work-b, which may not receive restricted data, is not chosen
        for key in ["a", "b", "c", "d"] {
            assert_eq!(m.pick("worker", key, DataClass::Restricted, None).unwrap().id, "work-a");
        }
        // public data is spread over the two
        let ids: std::collections::BTreeSet<_> = (0..40).map(|i| m.pick("worker", &format!("job-{i}"), DataClass::Public, None).unwrap().id.clone()).collect();
        assert_eq!(ids.len(), 2);
        // the verifier is on a different family from the finder
        assert_eq!(m.pick("verifier", "x", DataClass::Public, Some("fam-b")).unwrap().id, "ver-c");
        // local_only only goes to the local model
        assert_eq!(m.pick("verifier", "x", DataClass::LocalOnly, None).unwrap().id, "ver-c");
        assert!(m.pick("worker", "x", DataClass::LocalOnly, None).is_none());
    }

    #[test]
    fn rejects_unsafe_manifest() {
        assert!(Manifest::parse(&SAMPLE.replace("planner = [\"plan-a\"]", "planner = [\"missing\"]")).is_err());
        let http = "[[model]]\nid=\"x\"\nprovider=\"anthropic\"\nfamily=\"a\"\nendpoint=\"http://example.com/v1\"\nmax_data_class=\"public\"\n";
        assert!(Manifest::parse(http).is_err(), "plaintext external endpoints are not accepted");
        assert!(Manifest::parse(&http.replace("http://example.com", "http://127.0.0.1:8000")).is_ok());
    }

    #[test]
    fn claims_cannot_be_altered() {
        let key = b"k".repeat(32);
        let c = Claims { run_id: "run-1".into(), job_id: Some("job-1".into()), role: "worker".into(), data_class: "local_only".into(), model_id: "ver-c".into(), exp_utc_ns: 2_000, nonce: "n".into() };
        let t = sign_claims(&key, &c);
        assert_eq!(verify_claims(&key, &t, 1_000).unwrap(), c);
        assert!(verify_claims(&key, &t, 3_000).is_err(), "expired");
        assert!(verify_claims(b"other-key", &t, 1_000).is_err());
        // a pass with an altered data class does not pass
        let mut forged = c.clone();
        forged.data_class = "public".into();
        let forged_body = hex::encode(serde_json::to_vec(&forged).unwrap());
        let sig = t.split_once('.').unwrap().1;
        assert!(verify_claims(&key, &format!("{forged_body}.{sig}"), 1_000).is_err());
    }
}
