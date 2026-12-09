//! Effect labels, six levels in all.
//!
//! A label is decided by the effect that actually happens, not by the tool's name. When in doubt, use the stronger one.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Analysis of data already captured. Touches neither the device nor the air.
    Offline,
    /// Receive and read only. Sends nothing.
    Passive,
    /// Sends radio signals or packets.
    Transmit,
    /// Changes the target's state in a way that can be undone.
    Modify,
    /// A write that stays on the target.
    PersistentWrite,
    /// A change that cannot be undone.
    Destructive,
}

/// How each label is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Allowed automatically (as long as it is in scope).
    Auto,
    /// Explicit prior approval, bound to the operation, target, arguments and expiry.
    Approval,
    /// Individual approval: each use needs an approval that matches the arguments exactly.
    IndividualApproval,
    /// Forbidden in principle. Not executed even with an approval.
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

    /// Whether it touches a device or the air. Such operations are recorded as "intent → execution → outcome".
    pub fn touches_target(self) -> bool {
        self != Effect::Offline
    }

    /// Whether it can change state. Such operations must not be re-run automatically when the outcome is unknown.
    pub fn changes_state(self) -> bool {
        self >= Effect::Transmit
    }
}

impl std::fmt::Display for Effect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Data classes. The Model Gateway uses them to decide what may be sent.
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
