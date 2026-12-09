//! Yatimata: ハードウェアセキュリティ研究のための実行基盤。
//! 設計は Yatimata.md、モジュールの対応は README.md を参照。

pub mod ble;
pub mod cap;
pub mod config;
pub mod console;
pub mod setup;
pub mod drivers;
pub mod effect;
pub mod gateway;
pub mod graph;
pub mod kernel;
pub mod metrics;
pub mod models;
pub mod monitor;
pub mod oracle;
pub mod roles;
pub mod rpc;
pub mod sched;
pub mod schema;
pub mod scope;
pub mod siwc;
pub mod store;
pub mod util;
pub mod verify;
pub mod watchdog;
