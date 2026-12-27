//! Measures the budgets of `docs/brief.md` and fails when one is exceeded.
//!
//! Uses a log of 1 GB in `target/budgets`, which is made on the first run.
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_sshtidy");
const STARTS: usize = 200;
const ROUNDS: usize = 5;
const LOG_SIZE: u64 = 1_000_000_000;
const MAX_START: Duration = Duration::from_millis(50);
const MAX_READ: Duration = Duration::from_secs(5);
const MAX_RESIDENT_MB: u64 = 50;

fn main() -> io::Result<ExitCode> {
    let mut out = io::stdout().lock();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/budgets");
    let log = log(&directory)?;
    let mut starts = Vec::new();
    for _ in 0..STARTS {
        starts.push(time(BINARY.as_ref(), &["--version".into()])?);
    }
    starts.sort();
    let start = starts[STARTS * 99 / 100];
    writeln!(
        out,
        "start, 99th percentile: {start:?}, maximum: {:?}",
        starts[STARTS - 1]
    )?;

    let arguments = [directory.join("ssh"), "--log".into(), log];
    let mut reads = Vec::new();
    for _ in 0..ROUNDS {
        reads.push(time(BINARY.as_ref(), &arguments)?);
    }
    reads.sort();
    let read = reads[ROUNDS / 2];
    writeln!(
        out,
        "a log of 1 GB, median of {ROUNDS}: {read:?}, slowest: {:?}",
        reads[ROUNDS - 1]
    )?;
    let resident = resident_mb(&arguments)?;
    writeln!(out, "resident memory for it: {resident:?} MB")?;

    let is_within = start < MAX_START
        && read < MAX_READ
        && resident.is_some_and(|resident| resident < MAX_RESIDENT_MB);
    writeln!(
        out,
        "{}",
        if is_within {
            "within budget"
        } else {
            "OVER BUDGET"
        }
    )?;
    Ok(if is_within {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn time(program: &Path, arguments: &[PathBuf]) -> io::Result<Duration> {
    let start = Instant::now();
    Command::new(program)
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(start.elapsed())
}

/// What `time` says about the memory of a run.
fn resident_mb(arguments: &[PathBuf]) -> io::Result<Option<u64>> {
    let is_mac = cfg!(target_os = "macos");
    let output = Command::new("/usr/bin/time")
        .arg(if is_mac { "-l" } else { "-v" })
        .arg(BINARY)
        .args(arguments)
        .stdout(Stdio::null())
        .output()?;
    let text = String::from_utf8_lossy(&output.stderr);
    let line = text
        .lines()
        .find(|line| line.to_lowercase().contains("maximum resident"));
    let number = line.and_then(|line| line.split_whitespace().find_map(|word| word.parse().ok()));
    Ok(number.map(|size: u64| {
        if is_mac {
            size / 1_000_000
        } else {
            size / 1_000
        }
    }))
}

/// Attempts of strangers, as they fill the logs of servers, and one login in a
/// thousand lines. The lines of two servers take turns.
fn log(directory: &Path) -> io::Result<PathBuf> {
    let path = directory.join("central.log");
    if path
        .metadata()
        .is_ok_and(|metadata| metadata.len() >= LOG_SIZE)
    {
        return Ok(path);
    }
    fs::create_dir_all(directory.join("ssh"))?;
    let mut file = BufWriter::new(File::create(&path)?);
    let mut size = 0;
    let mut number: u64 = 0;
    while size < LOG_SIZE {
        let second = number / 100;
        let (day, hour) = (second / 86_400 % 28 + 1, second / 3_600 % 24);
        let time = format!(
            "2026-12-{day:02}T{hour:02}:{:02}:{:02}",
            second / 60 % 60,
            second % 60
        );
        let message = if number.is_multiple_of(1_000) {
            let user = number / 1_000 % 50;
            format!(
                "Accepted publickey for user{user} from 192.0.2.7 port 9 ssh2: ED25519 SHA256:{:043}",
                user * 10
            )
        } else {
            format!(
                "Invalid user admin{} from 192.0.2.{} port 9",
                number % 977,
                number % 251
            )
        };
        let line = format!(
            "{time}.123456+00:00 web{} sshd-session[{number}]: {message}\n",
            number % 2
        );
        file.write_all(line.as_bytes())?;
        size += line.len() as u64;
        number += 1;
    }
    file.flush()?;
    Ok(path)
}
