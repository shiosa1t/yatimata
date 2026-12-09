//! 計画役・作業役・検証役のプロセス。核のスケジューラが、仕事ごとに起動して破棄する。
//!
//! 権限の文字列は引数や環境変数ではなく、標準入力の 1 行(JSON)で受け取る。

use std::io::BufRead;

fn main() {
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() || line.trim().is_empty() {
        eprintln!("[yati-role] 起動情報を標準入力で渡すこと");
        std::process::exit(2);
    }
    let input: serde_json::Value = match serde_json::from_str(&line) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[yati-role] 起動情報が JSON でない: {e}");
            std::process::exit(2);
        }
    };
    if let Err(e) = yatimata::roles::run(&input) {
        // 権限の文字列は出力しない。
        eprintln!("[yati-role {}] {e:#}", input["role"].as_str().unwrap_or("?"));
        std::process::exit(1);
    }
}
