use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use tempfile::TempDir;

/// A directory with `ssh`, where the keys are, and the files of servers.
pub(crate) struct Lab(TempDir);

impl Lab {
    pub(crate) fn new() -> Self {
        let lab = Self(TempDir::new().unwrap());
        fs::create_dir(lab.path("ssh")).unwrap();
        lab
    }

    pub(crate) fn path(&self, path: impl AsRef<Path>) -> PathBuf {
        self.0.path().join(path)
    }

    pub(crate) fn write(&self, path: &str, content: impl AsRef<[u8]>) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    pub(crate) fn read(&self, path: &str) -> String {
        fs::read_to_string(self.path(path)).unwrap()
    }

    pub(crate) fn mode(&self, path: &str, mode: u32) {
        fs::set_permissions(self.path(path), fs::Permissions::from_mode(mode)).unwrap();
    }

    pub(crate) fn keygen(&self, arguments: &[&str]) -> String {
        let mut command = Command::new("ssh-keygen");
        command
            .current_dir(self.0.path())
            .env("HOME", self.0.path());
        let output = command
            .args(arguments)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Makes a real key and gives its fingerprint.
    pub(crate) fn key(&self, path: &str, more: &[&str]) -> String {
        let arguments = ["-q", "-N", "", "-C", "made up", "-f", path];
        self.keygen(&[&arguments[..], more].concat());
        self.fingerprint(path)
    }

    pub(crate) fn fingerprint(&self, path: &str) -> String {
        let listed = self.keygen(&["-l", "-f", path]);
        listed.split(' ').nth(1).unwrap().to_owned()
    }

    /// The line for `authorized_keys`.
    pub(crate) fn public(&self, key: &str) -> String {
        self.read(&format!("{key}.pub"))
    }

    pub(crate) fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sshtidy"));
        command
            .current_dir(self.0.path())
            .env("HOME", self.0.path())
            .args(arguments);
        command
    }

    pub(crate) fn run(&self, arguments: &[&str]) -> Run {
        Run::from(
            self.command(arguments)
                .stdin(Stdio::null())
                .output()
                .unwrap(),
        )
    }

    pub(crate) fn run_with_input(&self, arguments: &[&str], input: &str) -> Run {
        let mut command = self.command(arguments);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        Run::from(child.wait_with_output().unwrap())
    }

    pub(crate) fn json(&self, arguments: &[&str]) -> Value {
        let run = self.run(&[&["ssh", "--json"], arguments].concat());
        serde_json::from_str(&run.stdout).unwrap()
    }
}

/// A login as sshd writes it.
pub(crate) fn login(time: &str, host: &str, user: &str, fingerprint: &str) -> String {
    format!(
        "{time} {host} sshd-session[7]: Accepted publickey for {user} from 192.0.2.7 port 9 ssh2: \
         ED25519 {fingerprint}\n"
    )
}

/// What a finished run left behind.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Run {
    pub(crate) code: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl From<Output> for Run {
    fn from(output: Output) -> Self {
        Self {
            code: output.status.code(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }
}
