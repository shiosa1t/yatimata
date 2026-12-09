//! モデルの割り当て表(models.toml)と、Model Gateway 用の通行証。
//!
//! 役割とモデルの対応は設計に固定せず、このファイルに分ける。モデル ID、接続方式、
//! 文脈長、単価は実験のマニフェストとして、ハッシュを実行の記録に残す(設計書 7.1)。
//!
//! 通行証は核が仕事ごとに署名して作業役に渡す。役割・データ分類・使うモデルが
//! 入っており、作業役が書き換えると署名が合わなくなる。API キーは作業役には渡さない。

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
    /// `anthropic` / `openai_compat` / `openai_siwc`(ChatGPT プランの利用枠) / `scripted`
    pub provider: String,
    /// モデルの系統。検証役には、発見側と別の系統を割り当てる。
    pub family: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    /// API に渡すモデル名。省略時は id。
    #[serde(default)]
    pub api_model: Option<String>,
    /// 認証情報を持つ環境変数の名前。Gateway のプロセスだけが読む。
    #[serde(default)]
    pub auth_env: Option<String>,
    /// 認証情報を置いたファイル。短期トークンを外部の仕組みが更新する場合に使う。呼び出しごとに読み直す。
    #[serde(default)]
    pub auth_file: Option<String>,
    /// 認証情報の送り方。`x-api-key`(既定)か `bearer`。
    #[serde(default)]
    pub auth_scheme: Option<String>,
    /// このモデルに送ってよいデータ分類の上限。
    pub max_data_class: String,
    #[serde(default)]
    pub context_tokens: Option<u64>,
    #[serde(default)]
    pub max_output_tokens: Option<u64>,
    /// 単価(100 万トークンあたりのドル)。
    #[serde(default)]
    pub price_in_per_mtok: Option<f64>,
    #[serde(default)]
    pub price_out_per_mtok: Option<f64>,
    /// 推論の強さ(`openai_siwc` 用。省略時はモデルの既定)。
    #[serde(default)]
    pub reasoning_effort: Option<String>,
    /// `scripted` 用の台本ファイル。
    #[serde(default)]
    pub script: Option<String>,
    /// 無人運用に使ってよいか。公式に非対話の認証手段がない接続先は false にする。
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
    /// 画面のアシスタント。記録を読んで画面を動かすだけで、機器には触れない。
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
        let text = std::fs::read_to_string(path).with_context(|| format!("モデルの割り当て表が読めない: {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Manifest> {
        let f: ManifestFile = toml::from_str(text).context("モデルの割り当て表の書式が不正")?;
        for m in &f.model {
            if !crate::scope::is_plain_id(&m.id) {
                bail!("モデル ID に使えない文字がある: {:?}", m.id);
            }
            if DataClass::parse(&m.max_data_class).is_none() {
                bail!("モデル {} の max_data_class が不正", m.id);
            }
            match m.provider.as_str() {
                "anthropic" | "openai_compat" => {
                    let ep = m.endpoint.as_deref().ok_or_else(|| anyhow!("モデル {} に endpoint がない", m.id))?;
                    // local_only のデータを受けるモデル以外は、暗号化された接続に限る。
                    let local = ep.starts_with("http://127.0.0.1") || ep.starts_with("http://localhost") || ep.starts_with("http://[::1]");
                    if !ep.starts_with("https://") && !local {
                        bail!("モデル {} の endpoint は https か、このホスト自身に限る", m.id);
                    }
                }
                "openai_siwc" => {
                    // 接続先は固定。ChatGPT プランの利用枠で呼べるのは、公開の Responses API だけ。
                    if m.endpoint.as_deref().map(|e| e != crate::siwc::RESPONSES_URL).unwrap_or(false) {
                        bail!("モデル {} の endpoint は {} に限る(省略できる)", m.id, crate::siwc::RESPONSES_URL);
                    }
                }
                "scripted" => {
                    if m.script.is_none() {
                        bail!("モデル {} に script がない", m.id);
                    }
                }
                other => bail!("モデル {} の provider が不正: {other:?}", m.id),
            }
        }
        // 系統(family)は、検証役を発見側と別のモデルにするための札。
        // 同じ接続先の同じモデルに別の系統を名乗らせると、同じモデルが「独立した検証役」として通ってしまう。
        for (i, a) in f.model.iter().enumerate() {
            for b in &f.model[i + 1..] {
                if a.provider == b.provider && a.endpoint == b.endpoint && a.api_model() == b.api_model() && a.family != b.family {
                    bail!(
                        "モデル {} と {} は同じ接続先の同じモデル({})なのに、系統が違う({} / {})。同じモデルは同じ系統にすること",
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
                    bail!("役割 {role} に、定義のないモデル {id} が割り当てられている");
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

    /// 役割に割り当てるモデルを選ぶ。
    ///
    /// - データ分類を送れないモデルは除く(local_only はローカルモデルにしか行かない)。
    /// - `exclude_family` と同じ系統は除く(検証役を発見側と別系統にする)。
    /// - 候補が複数あれば `key` で振り分ける(作業役を 2 つのモデルに半々で割る)。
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

// ---------- Gateway の通行証 ----------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Claims {
    pub run_id: String,
    pub job_id: Option<String>,
    pub role: String,
    pub data_class: String,
    pub model_id: String,
    /// 期限(UTC ナノ秒)。
    pub exp_utc_ns: i64,
    pub nonce: String,
}

type HmacSha256 = Hmac<Sha256>;

fn mac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC は任意の長さの鍵を受け付ける");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

/// 核と Gateway が共有する鍵を読む。無ければ作る(所有者だけが読める)。
pub fn load_or_create_key(path: &Path) -> Result<Vec<u8>> {
    if let Ok(s) = std::fs::read_to_string(path) {
        return hex::decode(s.trim()).map_err(|_| anyhow!("Gateway の鍵が壊れている"));
    }
    use std::os::unix::fs::OpenOptionsExt;
    let key = util::new_token();
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).with_context(|| format!("Gateway の鍵を作れない: {}", path.display()))?;
    std::io::Write::write_all(&mut f, key.as_bytes())?;
    Ok(hex::decode(key)?)
}

pub fn sign_claims(key: &[u8], c: &Claims) -> String {
    let body = hex::encode(serde_json::to_vec(c).expect("通行証は JSON にできる"));
    format!("{body}.{}", hex::encode(mac(key, body.as_bytes())))
}

pub fn verify_claims(key: &[u8], token: &str, now_utc_ns: i64) -> Result<Claims> {
    let (body, sig) = token.split_once('.').ok_or_else(|| anyhow!("通行証の形式が不正"))?;
    let sig = hex::decode(sig).map_err(|_| anyhow!("通行証の署名が不正"))?;
    if !util::ct_eq(&mac(key, body.as_bytes()), &sig) {
        bail!("通行証の署名が一致しない");
    }
    let c: Claims = serde_json::from_slice(&hex::decode(body)?).context("通行証の中身が読めない")?;
    if now_utc_ns >= c.exp_utc_ns {
        bail!("通行証の期限が切れている");
    }
    Ok(c)
}

/// Gateway から核への報告に付ける証明。鍵を知っているプロセスだけが作れる。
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
        // restricted を送れない work-b は選ばれない
        for key in ["a", "b", "c", "d"] {
            assert_eq!(m.pick("worker", key, DataClass::Restricted, None).unwrap().id, "work-a");
        }
        // public なら 2 つに振り分けられる
        let ids: std::collections::BTreeSet<_> = (0..40).map(|i| m.pick("worker", &format!("job-{i}"), DataClass::Public, None).unwrap().id.clone()).collect();
        assert_eq!(ids.len(), 2);
        // 検証役は発見側と別系統
        assert_eq!(m.pick("verifier", "x", DataClass::Public, Some("fam-b")).unwrap().id, "ver-c");
        // local_only はローカルモデルにしか行かない
        assert_eq!(m.pick("verifier", "x", DataClass::LocalOnly, None).unwrap().id, "ver-c");
        assert!(m.pick("worker", "x", DataClass::LocalOnly, None).is_none());
    }

    #[test]
    fn rejects_unsafe_manifest() {
        assert!(Manifest::parse(&SAMPLE.replace("planner = [\"plan-a\"]", "planner = [\"missing\"]")).is_err());
        let http = "[[model]]\nid=\"x\"\nprovider=\"anthropic\"\nfamily=\"a\"\nendpoint=\"http://example.com/v1\"\nmax_data_class=\"public\"\n";
        assert!(Manifest::parse(http).is_err(), "平文の外部接続は受け付けない");
        assert!(Manifest::parse(&http.replace("http://example.com", "http://127.0.0.1:8000")).is_ok());
    }

    #[test]
    fn claims_cannot_be_altered() {
        let key = b"k".repeat(32);
        let c = Claims { run_id: "run-1".into(), job_id: Some("job-1".into()), role: "worker".into(), data_class: "local_only".into(), model_id: "ver-c".into(), exp_utc_ns: 2_000, nonce: "n".into() };
        let t = sign_claims(&key, &c);
        assert_eq!(verify_claims(&key, &t, 1_000).unwrap(), c);
        assert!(verify_claims(&key, &t, 3_000).is_err(), "期限切れ");
        assert!(verify_claims(b"other-key", &t, 1_000).is_err());
        // データ分類を書き換えた通行証は通らない
        let mut forged = c.clone();
        forged.data_class = "public".into();
        let forged_body = hex::encode(serde_json::to_vec(&forged).unwrap());
        let sig = t.split_once('.').unwrap().1;
        assert!(verify_claims(&key, &format!("{forged_body}.{sig}"), 1_000).is_err());
    }
}
