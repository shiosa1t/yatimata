//! The planner / worker / verifier process. The kernel's scheduler starts one per job and throws it away.
//!
//! The grant token arrives as one line of JSON on standard input, never as an argument or an environment variable.

use std::io::BufRead;

fn main() {
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() || line.trim().is_empty() {
        eprintln!("[yati-role] pass the start-up information on standard input");
        std::process::exit(2);
    }
    let input: serde_json::Value = match serde_json::from_str(&line) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[yati-role] the start-up information is not JSON: {e}");
            std::process::exit(2);
        }
    };
    if let Err(e) = yatimata::roles::run(&input) {
        // Never print the grant token.
        eprintln!("[yati-role {}] {e:#}", input["role"].as_str().unwrap_or("?"));
        std::process::exit(1);
    }
}
