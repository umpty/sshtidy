use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::Stdio;

use crate::common::{Lab, login};

#[test]
fn a_name_cannot_deceive_the_reader() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    let name = "a\n\u{1b}[31mweak: none\u{202e}";
    fs::rename(lab.path("ssh/key"), lab.path("ssh").join(name)).unwrap();
    let public = lab.public("ssh/key");
    fs::remove_file(lab.path("ssh/key.pub")).unwrap();
    lab.write(
        "web1.keys",
        public.replace("made up", "\u{1b}]0;x\u{7}\u{200b}"),
    );
    for arguments in [
        &["ssh", "-a", "web1.keys"][..],
        &["ssh", "-a", "web1.keys", "--json"],
    ] {
        let run = lab.run(arguments);
        let all = [run.stdout, run.stderr].concat();
        assert!(
            !all.contains(['\u{1b}', '\u{7}', '\u{202e}', '\u{200b}']),
            "{all}"
        );
    }
    assert_eq!(lab.json(&[])["keys"][0]["path"], name);
}

#[test]
fn a_closed_pipe_keeps_the_answer() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "rsa", "-b", "1024"]);
    let mut command = lab.command(&["ssh", "--check"]);
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!((output.status.code(), output.stderr.len()), (Some(1), 0));
}

#[test]
fn changes_nothing() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.mode("ssh/key", 0o644);
    lab.write("web1.keys", lab.public("ssh/key"));
    lab.write("log", login("2026-12-20T01:00:00Z", "web1", "root", &key));
    let state = || {
        let files = ["ssh", ""].map(|directory| fs::read_dir(lab.path(directory)).unwrap());
        let state = files.into_iter().flatten().map(|entry| {
            let entry = entry.unwrap();
            let metadata = entry.metadata().unwrap();
            let state = (
                metadata.ino(),
                metadata.mode(),
                metadata.mtime_nsec(),
                metadata.ctime_nsec(),
            );
            (entry.path(), state)
        });
        state.collect::<BTreeMap<PathBuf, _>>()
    };
    let before = state();
    lab.run(&["ssh", "-a", "web1.keys", "-l", "log", "--check"]);
    assert_eq!(state(), before);
}
