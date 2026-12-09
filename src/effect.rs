//! 副作用ラベル(設計書 6.2、Arsenal 資料「副作用ラベルは 4 段階」)。
//!
//! ラベルはツール名ではなく、実際に起きる副作用で決める。迷ったら強い方を付ける。
//! Arsenal 資料の 4 段階(受動/送信/変更/破壊)に、設計書 6.2 の
//! 「オフライン解析」と「永続的な書き込み」を足した 6 段階で持つ。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// 取得済みデータの解析。実機にも電波にも触れない。
    Offline,
    /// 受信と読み取りのみ。何も送らない。
    Passive,
    /// 電波やパケットを送る。
    Transmit,
    /// 元に戻せる形で対象の状態を変える。
    Modify,
    /// 対象に残る書き込み。
    PersistentWrite,
    /// 元に戻せない変更。
    Destructive,
}

/// ラベルごとの扱い(設計書 6.2 の表)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// 自動許可(スコープ内であること)。
    Auto,
    /// 明示的な事前承認。操作・対象・引数・期限に束縛する。
    Approval,
    /// 個別承認。引数まで完全一致する承認を 1 回ごとに要する。
    IndividualApproval,
    /// 原則禁止。承認があっても実行しない。
    Forbidden,
}

impl Effect {
    pub fn gate(self) -> Gate {
        match self {
            Effect::Offline | Effect::Passive => Gate::Auto,
            Effect::Transmit | Effect::Modify => Gate::Approval,
            Effect::PersistentWrite => Gate::IndividualApproval,
            Effect::Destructive => Gate::Forbidden,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Offline => "offline",
            Effect::Passive => "passive",
            Effect::Transmit => "transmit",
            Effect::Modify => "modify",
            Effect::PersistentWrite => "persistent_write",
            Effect::Destructive => "destructive",
        }
    }

    pub fn parse(s: &str) -> Option<Effect> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "offline" => Effect::Offline,
            "passive" => Effect::Passive,
            "transmit" => Effect::Transmit,
            "modify" => Effect::Modify,
            "persistent_write" => Effect::PersistentWrite,
            "destructive" => Effect::Destructive,
            _ => return None,
        })
    }

    /// 実機や電波に触れるか。触れる操作は「意図 → 実行 → 結果」の順で記録する。
    pub fn touches_target(self) -> bool {
        self != Effect::Offline
    }

    /// 状態を変えうるか。成否不明のとき自動で再実行してはいけない操作(設計書 3.3、5.2 L4)。
    pub fn changes_state(self) -> bool {
        self >= Effect::Transmit
    }
}

impl std::fmt::Display for Effect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// データ分類(設計書 2.2)。Model Gateway が送信の可否を決めるのに使う。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    Public,
    Restricted,
    LocalOnly,
}

impl DataClass {
    pub fn as_str(self) -> &'static str {
        match self {
            DataClass::Public => "public",
            DataClass::Restricted => "restricted",
            DataClass::LocalOnly => "local_only",
        }
    }
    pub fn parse(s: &str) -> Option<DataClass> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "public" => DataClass::Public,
            "restricted" => DataClass::Restricted,
            "local_only" => DataClass::LocalOnly,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_matches_severity() {
        assert!(Effect::Offline < Effect::Passive);
        assert!(Effect::Passive < Effect::Transmit);
        assert!(Effect::Transmit < Effect::Modify);
        assert!(Effect::Modify < Effect::PersistentWrite);
        assert!(Effect::PersistentWrite < Effect::Destructive);
    }

    #[test]
    fn gates_follow_policy_table() {
        assert_eq!(Effect::Offline.gate(), Gate::Auto);
        assert_eq!(Effect::Passive.gate(), Gate::Auto);
        assert_eq!(Effect::Transmit.gate(), Gate::Approval);
        assert_eq!(Effect::Modify.gate(), Gate::Approval);
        assert_eq!(Effect::PersistentWrite.gate(), Gate::IndividualApproval);
        assert_eq!(Effect::Destructive.gate(), Gate::Forbidden);
    }

    #[test]
    fn parse_round_trip() {
        for e in [
            Effect::Offline,
            Effect::Passive,
            Effect::Transmit,
            Effect::Modify,
            Effect::PersistentWrite,
            Effect::Destructive,
        ] {
            assert_eq!(Effect::parse(e.as_str()), Some(e));
        }
        assert_eq!(Effect::parse("everything"), None);
    }
}
