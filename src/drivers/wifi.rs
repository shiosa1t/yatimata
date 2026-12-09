//! Wi-Fi アダプタ(モニターモード、受信専用)。
//!
//! `wifi.capture` は、許可範囲にある BSSID とチャンネルのフレームだけを取得する。
//! キャプチャのフィルタはこのドライバが BSSID から組み立てる。モデルが渡した
//! フィルタ式は受け取らない。範囲外の端末のフレームは保存されない。
//!
//! 能動的なスキャンはプローブ要求を送るので「送信」にあたり、ここには含めない。

use super::proc::{self, ToolRun};
use super::{cfg_req, cfg_str, Device};
use crate::cap::{reason, Capability, CheckEnv, Checked, ExecCtx, NewRecord, Output, Refusal};
use crate::effect::Effect;
use crate::schema::{Field, Schema, Ty};
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use std::any::Any;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const KIND: &str = "wifi_monitor";
pub const PCAP_MEDIA: &str = "application/vnd.tcpdump.pcap";

pub struct WifiAdapter {
    id: String,
    /// 使うインタフェース(例: wlan1)。
    iface: String,
    /// 取得のあいだだけ作るモニター用インタフェースの名前。
    mon_iface: String,
    /// 想定するドライバ名と MAC。違う機材を誤って操作しないために照合する。
    expect_driver: Option<String>,
    expect_mac: Option<String>,
    scratch: PathBuf,
}

pub fn build(id: &str, cfg: &toml::Table, base: &Path) -> Result<Arc<dyn Device>> {
    let iface = cfg_req(cfg, "iface")?.to_string();
    let mon_iface = cfg_str(cfg, "mon_iface").unwrap_or("ymon0").to_string();
    for name in [&iface, &mon_iface] {
        // インタフェース名はコマンドの引数と sysfs のパスに入るので、形を限定する。
        if name.is_empty() || name.len() > 15 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            bail!("インタフェース名が不正: {name:?}");
        }
    }
    if iface == mon_iface {
        bail!("iface と mon_iface は別の名前にする");
    }
    let expect_mac = match cfg_str(cfg, "expect_mac") {
        Some(m) => Some(util::normalize_mac(m).ok_or_else(|| anyhow!("expect_mac が MAC アドレスでない"))?),
        None => None,
    };
    Ok(Arc::new(WifiAdapter {
        id: id.to_string(),
        iface,
        mon_iface,
        expect_driver: cfg_str(cfg, "expect_driver").map(str::to_string),
        expect_mac,
        scratch: base.join("run").join("scratch"),
    }))
}

fn sysfs(iface: &str, rel: &str) -> PathBuf {
    Path::new("/sys/class/net").join(iface).join(rel)
}

impl WifiAdapter {
    fn mac(&self) -> Result<String> {
        let raw = std::fs::read_to_string(sysfs(&self.iface, "address"))
            .with_context(|| format!("インタフェース {} がない", self.iface))?;
        util::normalize_mac(&raw).ok_or_else(|| anyhow!("{} の MAC が読めない", self.iface))
    }

    fn driver(&self) -> Result<String> {
        let link = std::fs::read_link(sysfs(&self.iface, "device/driver")).with_context(|| format!("{} のドライバが分からない", self.iface))?;
        Ok(link.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default())
    }

    fn phy(&self) -> Result<String> {
        let name = std::fs::read_to_string(sysfs(&self.iface, "phy80211/name"))
            .with_context(|| format!("{} は無線インタフェースではない", self.iface))?;
        Ok(name.trim().to_string())
    }

    fn quick(&self, program: &str, args: &[&str]) -> Result<proc::ToolResult> {
        proc::run_quick(program, args, &self.id, &self.scratch)
    }

    fn mon_exists(&self) -> bool {
        sysfs(&self.mon_iface, "address").exists()
    }

    /// モニター用インタフェースを作り、指定のチャンネルに合わせる。
    fn monitor_up(&self, channel: u32) -> Result<()> {
        let phy = self.phy()?;
        // NetworkManager が途中で設定を戻さないよう、一時的に管理から外す。無ければ何もしない。
        if crate::cap::find_tool("nmcli").is_some() {
            self.quick("nmcli", &["device", "set", &self.iface, "managed", "no"]).ok();
        }
        proc::expect_ok(self.quick("ip", &["link", "set", &self.iface, "down"])?, "インタフェースの停止")?;
        if self.mon_exists() {
            self.quick("iw", &["dev", &self.mon_iface, "del"]).ok();
        }
        proc::expect_ok(
            self.quick("iw", &["phy", &phy, "interface", "add", &self.mon_iface, "type", "monitor"])?,
            "モニター用インタフェースの作成",
        )?;
        proc::expect_ok(self.quick("ip", &["link", "set", &self.mon_iface, "up"])?, "モニター用インタフェースの起動")?;
        proc::expect_ok(
            self.quick("iw", &["dev", &self.mon_iface, "set", "channel", &channel.to_string()])?,
            "チャンネルの設定",
        )?;
        Ok(())
    }

    /// モニター用インタフェースを消し、元の管理状態に戻す。
    fn monitor_down(&self) -> Result<()> {
        let mut first_err = None;
        if self.mon_exists() {
            match self.quick("iw", &["dev", &self.mon_iface, "del"]) {
                Ok(r) if r.exit_code == Some(0) => {}
                Ok(r) => first_err = Some(anyhow!("モニター用インタフェースを消せない: {}", r.stderr.trim())),
                Err(e) => first_err = Some(e),
            }
        }
        if crate::cap::find_tool("nmcli").is_some() {
            self.quick("nmcli", &["device", "set", &self.iface, "managed", "yes"]).ok();
        }
        first_err.map_or(Ok(()), Err)
    }
}

impl Device for WifiAdapter {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> &'static str {
        KIND
    }
    fn describe(&self) -> Value {
        json!({"id": self.id, "kind": KIND, "iface": self.iface, "mon_iface": self.mon_iface,
               "expect_driver": self.expect_driver, "expect_mac": self.expect_mac, "direction": "rx_only"})
    }
    fn probe(&self) -> Result<Value> {
        let (mac, driver, phy) = (self.mac()?, self.driver()?, self.phy()?);
        if let Some(want) = &self.expect_mac {
            if *want != mac {
                bail!("{} の MAC が想定と違う(想定 {want}、実際 {mac})。別の機材の可能性があるので使わない", self.iface);
            }
        }
        if let Some(want) = &self.expect_driver {
            if *want != driver {
                bail!("{} のドライバが想定と違う(想定 {want}、実際 {driver})", self.iface);
            }
        }
        // SAFETY: geteuid は副作用のない問い合わせ。
        let root = unsafe { libc::geteuid() } == 0;
        Ok(json!({"iface": self.iface, "mac": mac, "driver": driver, "phy": phy,
                  "can_configure": root, "note": if root { Value::Null } else { json!("モニターモードの設定には root 権限が要る") }}))
    }
    fn stop(&self) -> Result<()> {
        proc::kill_for(&self.id);
        // 子プロセスが終わるのを少し待ってから、インタフェースを片付ける。
        for _ in 0..50 {
            if proc::active_for(&self.id) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.monitor_down()
    }
    fn verify_stopped(&self) -> Result<bool> {
        Ok(proc::active_for(&self.id) == 0 && !self.mon_exists())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// モニター(画面で見続けるための短い受信)。1 チャンネルに合わせて `dwell` だけ受け、
/// ビーコンとプローブ応答の pcap をメモリに読んで返す。ファイルは残さない。
/// `only_bssid` があるときは、その BSSID が出したものだけを通す(許可範囲の対象だけを見るとき)。
/// フレームは先頭 400 バイトまでしか取らない。
pub fn survey(dev: &WifiAdapter, channel: u32, dwell: Duration, only_bssid: Option<&[String]>, cancel: &std::sync::atomic::AtomicBool) -> Result<Vec<u8>> {
    dev.probe()?;
    let tcpdump = crate::cap::find_tool("tcpdump").ok_or_else(|| anyhow!("tcpdump がない"))?;
    std::fs::create_dir_all(&dev.scratch).ok();
    let out_path = dev.scratch.join(format!("monitor-{}.pcap", dev.id));
    if let Err(e) = dev.monitor_up(channel) {
        dev.monitor_down().ok();
        return Err(e.context("モニターモードの準備"));
    }
    let mut args: Vec<String> = ["-i", &dev.mon_iface, "-n", "-U", "-s", "400", "-y", "IEEE802_11_RADIO", "-w"].iter().map(|s| s.to_string()).collect();
    args.push(out_path.to_string_lossy().to_string());
    if unsafe { libc::geteuid() } == 0 {
        args.extend(["-Z".to_string(), "root".to_string()]);
    }
    // フィルタはここで組み立てる。
    args.extend(["(", "type", "mgt", "subtype", "beacon", "or", "type", "mgt", "subtype", "probe-resp", ")"].iter().map(|s| s.to_string()));
    if let Some(list) = only_bssid {
        args.extend(["and".to_string(), "(".to_string()]);
        for (i, b) in list.iter().enumerate() {
            if i > 0 {
                args.push("or".into());
            }
            args.extend(["wlan".to_string(), "addr3".to_string(), b.to_ascii_lowercase()]);
        }
        args.push(")".into());
    }
    let run = proc::run(ToolRun {
        program: &tcpdump,
        args,
        owner: &dev.id,
        time_limit: dwell,
        cancel: Some(cancel),
        stop_when: None,
        stop_signal: libc::SIGINT,
        scratch: &dev.scratch,
    });
    // 成否にかかわらず、必ず機材を元に戻す。
    let teardown = dev.monitor_down();
    let data = std::fs::read(&out_path);
    std::fs::remove_file(&out_path).ok();
    let run = run?;
    if run.cancelled {
        bail!("取り消された");
    }
    if !run.timed_out && run.exit_code != Some(0) {
        bail!("tcpdump が失敗した: {}", run.stderr.trim().lines().last().unwrap_or(""));
    }
    teardown.context("モニターモードの後片付け")?;
    data.map_err(|_| anyhow!("tcpdump が出力を作らなかった: {}", run.stderr.trim().lines().last().unwrap_or("")))
}

/// tcpdump が終了時に出す統計を読む。(取得数, フィルタ通過数, カーネルでの取りこぼし)
pub fn parse_tcpdump_stats(stderr: &str) -> (Option<i64>, Option<i64>, Option<i64>) {
    let grab = |suffix: &str| -> Option<i64> {
        stderr
            .lines()
            .find(|l| l.trim_end().ends_with(suffix))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|n| n.parse().ok())
    };
    (grab("packets captured"), grab("packets received by filter"), grab("packets dropped by kernel"))
}

/// `wifi.capture`: モニターモードで、指定した BSSID とチャンネルのフレームを取得する。
pub struct WifiCapture;

impl Capability for WifiCapture {
    fn name(&self) -> &'static str {
        "wifi.capture"
    }
    fn effect(&self) -> Effect {
        Effect::Passive
    }
    fn description(&self) -> &'static str {
        "モニターモードで、指定した BSSID とチャンネルのフレームを受信して pcap として保存する。何も送信しない"
    }
    fn schema(&self) -> Schema {
        Schema(vec![
            Field::req("bssid", Ty::Mac, "対象の BSSID(許可範囲と照合される)"),
            Field::req("channel", Ty::Int { min: 1, max: 177 }, "チャンネル(許可範囲と照合される)"),
            Field::opt("duration_s", Ty::Int { min: 1, max: 3600 }, "取得する秒数。省略時は 10。上限は許可範囲で決まる"),
        ])
    }
    fn device_kind(&self) -> Option<&'static str> {
        Some(KIND)
    }
    fn required_tools(&self) -> &'static [&'static str] {
        &["tcpdump", "iw", "ip"]
    }
    fn check(&self, args: &Map<String, Value>, env: &CheckEnv) -> Result<Checked, Refusal> {
        let bssid = args["bssid"].as_str().unwrap_or("");
        let channel = args["channel"].as_i64().unwrap_or(0) as u32;
        if !env.scope.bssid.iter().any(|b| b == bssid) {
            return Err(Refusal::out_of_scope(format!("bssid {bssid} is not in the scope")));
        }
        if !env.scope.channels.contains(&channel) {
            return Err(Refusal::out_of_scope(format!("channel {channel} is not in the scope")));
        }
        let duration_ms = args.get("duration_s").and_then(|v| v.as_i64()).unwrap_or(10) * 1000;
        if duration_ms > env.scope.op_time_ms {
            return Err(Refusal::new(
                reason::ARGUMENT_OUT_OF_RANGE,
                format!("duration_s は許可範囲の上限 {} 秒まで", env.scope.op_time_ms / 1000),
            ));
        }
        let dev = env
            .devices
            .first_of_kind(KIND)
            .ok_or_else(|| Refusal::new(reason::DEVICE_UNAVAILABLE, "Wi-Fi アダプタが登録されていない"))?;
        let mut a = args.clone();
        a.insert("duration_s".into(), json!(duration_ms / 1000));
        Ok(Checked {
            args: a,
            asset_id: format!("wifi:{bssid}"),
            effect: Effect::Passive,
            device_id: Some(dev.id().to_string()),
            time_limit_ms: duration_ms,
            size_limit: env.scope.capture_size,
        })
    }
    fn execute(&self, c: &Checked, ctx: &ExecCtx) -> Result<Output> {
        let dev_id = c.device_id.as_deref().unwrap_or("");
        let dev: &WifiAdapter = ctx.devices.downcast(dev_id).ok_or_else(|| anyhow!("機材 {dev_id} が Wi-Fi アダプタではない"))?;
        let bssid = c.args["bssid"].as_str().unwrap_or("").to_ascii_lowercase();
        let channel = c.args["channel"].as_i64().unwrap_or(0) as u32;
        // 触る前に、想定どおりの機材かを確かめる。
        dev.probe()?;
        let tcpdump = crate::cap::find_tool("tcpdump").ok_or_else(|| anyhow!("tcpdump がない"))?;
        let out_path = ctx.store.tmp_dir().join(format!("{}.pcap", ctx.call_id));

        let setup = dev.monitor_up(channel);
        if let Err(e) = setup {
            dev.monitor_down().ok();
            return Err(e.context("モニターモードの準備"));
        }
        let started_ns = util::utc_ns();
        let size_limit = c.size_limit;
        let watch = out_path.clone();
        let over = move || std::fs::metadata(&watch).map(|m| m.len() >= size_limit).unwrap_or(false);
        let mut args: Vec<String> =
            ["-i", &dev.mon_iface, "-n", "-U", "-y", "IEEE802_11_RADIO", "-w"].iter().map(|s| s.to_string()).collect();
        args.push(out_path.to_string_lossy().to_string());
        // root で動かすとき、tcpdump が権限を落として出力先に書けなくなるのを避ける。
        if unsafe { libc::geteuid() } == 0 {
            args.extend(["-Z".to_string(), "root".to_string()]);
        }
        // フィルタはここで組み立てる。対象の BSSID が関わるフレームだけを通す。
        for (i, addr) in ["addr1", "addr2", "addr3"].iter().enumerate() {
            if i > 0 {
                args.push("or".into());
            }
            args.extend(["wlan".to_string(), addr.to_string(), bssid.clone()]);
        }
        let run = proc::run(ToolRun {
            program: &tcpdump,
            args,
            owner: dev_id,
            time_limit: Duration::from_millis(c.time_limit_ms as u64),
            cancel: Some(&ctx.cancel),
            stop_when: Some(&over),
            stop_signal: libc::SIGINT,
            scratch: &dev.scratch,
        });
        let ended_ns = util::utc_ns();
        // 成否にかかわらず、必ず機材を元に戻す。
        let teardown = dev.monitor_down();
        let run = run?;
        if run.cancelled {
            std::fs::remove_file(&out_path).ok();
            bail!("取り消された");
        }
        // 時間で止めるのが正常な終わり方。それ以外で終了コードが 0 でなければ失敗。
        if !run.timed_out && !run.stopped_early && run.exit_code != Some(0) {
            std::fs::remove_file(&out_path).ok();
            bail!("tcpdump が失敗した: {}", run.stderr.trim().lines().last().unwrap_or(""));
        }
        teardown.context("モニターモードの後片付け")?;
        if !out_path.exists() {
            bail!("tcpdump が出力を作らなかった: {}", run.stderr.trim().lines().last().unwrap_or(""));
        }
        let (captured, received, dropped) = parse_tcpdump_stats(&run.stderr);
        let data = std::fs::read(&out_path)?;
        let overview = super::pcap::summarize(&data).map(|s| s.to_json()).unwrap_or_else(|e| json!({"error": e.to_string()}));
        Ok(Output {
            summary: json!({
                "bssid": c.args["bssid"], "channel": channel, "freq_mhz": crate::scope::wifi_channel_mhz(channel),
                "duration_ms": run.elapsed_ms,
                "frames_captured": captured, "frames_received_by_filter": received, "frames_dropped_by_kernel": dropped,
                "truncated_at_size_limit": run.stopped_early,
                "overview": overview,
            }),
            records: vec![NewRecord {
                path: out_path,
                media_type: PCAP_MEDIA,
                t_start_utc_ns: started_ns,
                t_end_utc_ns: ended_ns,
                dropped,
                truncated: run.stopped_early,
                meta: json!({"channel": channel, "bssid": c.args["bssid"], "iface": dev.iface, "tool": "tcpdump"}),
            }],
            active_ms: run.elapsed_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcpdump_statistics() {
        let s = "tcpdump: listening on ymon0, link-type IEEE802_11_RADIO\n12 packets captured\n340 packets received by filter\n3 packets dropped by kernel\n";
        assert_eq!(parse_tcpdump_stats(s), (Some(12), Some(340), Some(3)));
        assert_eq!(parse_tcpdump_stats("garbage"), (None, None, None));
    }

    #[test]
    fn rejects_unsafe_interface_names() {
        let mk = |iface: &str| {
            let t: toml::Table = toml::from_str(&format!("iface = {iface:?}")).unwrap();
            build("wifi0", &t, Path::new("/tmp"))
        };
        assert!(mk("wlan1").is_ok());
        assert!(mk("wlan1; reboot").is_err());
        assert!(mk("../../etc").is_err());
        assert!(mk("ymon0").is_err(), "モニター用の名前と同じにはできない");
    }
}
