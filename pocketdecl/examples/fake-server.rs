//! The fake Pocket ID as a stand-alone server for the byte-equal proof
//! against the old shell program: `fake-server <state.json|-> <ready-file>`
//! prints `URL <url>` on stdout, serves until stopped, and when the
//! `<ready-file>.stop` file appears dumps its state behind `=== state ===`
//! on stdout and its recorded write requests (one `WRITE <canonical>` line
//! per request) after `=== writes ===`.
//!
//! Not part of the shipped tool; it exists so the proof harness can run the
//! real old program (`bash apply.sh`) against the same fake the new binary
//! runs against.

#[path = "../tests/fake.rs"]
mod fake;

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let state_path = args.get(1).map(PathBuf::from);
    let ready_path = args.get(2).map(PathBuf::from);
    let state = match &state_path {
        Some(p) if p.to_string_lossy() != "-" => fake::read_state(p).expect("start state"),
        _ => fake::State::empty(),
    };
    let server = fake::Fake::start(state);
    println!("URL {}", server.url());
    let _ = std::io::stdout().flush();
    if let Some(p) = &ready_path {
        let _ = std::fs::write(p, server.url());
    }

    let stop = Arc::new(AtomicBool::new(false));
    // The harness ends the server by creating `<ready-file>.stop` after the
    // program under test has exited; the dump must still reach stdout.
    let stop_file = ready_path.as_ref().map(|p| {
        let mut s = p.clone().into_os_string();
        s.push(".stop");
        PathBuf::from(s)
    });
    loop {
        std::thread::sleep(std::time::Duration::from_millis(50));
        if stop.load(Ordering::SeqCst) {
            break;
        }
        if let Some(p) = &stop_file {
            if p.exists() {
                break;
            }
        }
    }
    fake::dump_state(&server);
    println!("=== writes ===");
    for w in server.write_requests() {
        println!("WRITE {w}");
    }
    let _ = std::io::stdout().flush();
    server.stop();
}
