use std::os::unix::fs::symlink;

use serde_json::Value;

use crate::common::Lab;

/// Every kind and format that `ssh-keygen` makes on each system.
const KINDS: [&[&str]; 14] = [
    &["-t", "ed25519"],
    &["-t", "ed25519", "-N", "a secret"],
    &["-t", "rsa", "-b", "1024"],
    &["-t", "rsa", "-b", "2048"],
    &["-t", "rsa", "-b", "3072", "-N", "a secret"],
    &["-t", "rsa", "-b", "2048", "-m", "PEM"],
    &["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "a secret"],
    &["-t", "rsa", "-b", "2048", "-m", "PKCS8"],
    &["-t", "rsa", "-b", "2048", "-m", "PKCS8", "-N", "a secret"],
    &["-t", "ecdsa"],
    &["-t", "ecdsa", "-b", "384", "-m", "PEM"],
    &["-t", "ecdsa", "-b", "521", "-m", "PKCS8"],
    &["-t", "ecdsa", "-m", "PEM", "-N", "a secret"],
    &["-t", "ecdsa", "-b", "521"],
];

fn has(key: &Value, code: &str) -> bool {
    let findings = key["findings"].as_array().expect("every key has findings");
    findings.iter().any(|finding| finding["code"] == code)
}

#[test]
fn agrees_with_ssh_keygen_on_every_kind() {
    let lab = Lab::new();
    let mut expected = Vec::new();
    for (index, kind) in KINDS.iter().enumerate() {
        let path = format!("ssh/{index:02}");
        lab.key(&path, kind);
        let listed = lab.keygen(&["-l", "-f", &path]);
        let words: Vec<_> = listed.split(' ').collect();
        let name = listed
            .trim_end()
            .rsplit_once('(')
            .unwrap()
            .1
            .trim_end_matches(')');
        expected.push((
            words[0].to_owned(),
            words[1].to_owned(),
            name.to_lowercase(),
        ));
    }
    let report = lab.json(&[]);
    for (index, (bits, fingerprint, name)) in expected.iter().enumerate() {
        let key = &report["keys"][index];
        assert_eq!(key["fingerprint"], *fingerprint, "{key}");
        assert_eq!(
            key["passphrase"],
            KINDS[index].contains(&"a secret"),
            "{key}"
        );
        assert!(
            key["type"].as_str().unwrap().contains(name.as_str()),
            "{key}"
        );
        if name != "ed25519" {
            assert_eq!(key["bits"].to_string(), *bits);
        }
        assert_eq!(has(key, "short-rsa"), bits == "1024");
        assert!(!has(key, "open-permissions"));
    }
    assert_eq!(report["failures"], Value::Array(Vec::new()));
}

#[test]
fn never_shows_a_private_part() {
    let lab = Lab::new();
    let mut secrets = Vec::new();
    for (index, kind) in KINDS.iter().enumerate() {
        let path = format!("ssh/{index:02}");
        lab.key(&path, kind);
        let public = lab.public(&path);
        let file = lab.read(&path);
        let body = file.lines().filter(|line| !line.contains([':', ' ']));
        let body: Vec<_> = body.collect();
        let start = body.len() / 2;
        secrets.extend(
            body[start..]
                .iter()
                .map(|line| line[..12.min(line.len())].to_owned()),
        );
        lab.write(&format!("ssh/{index:02}.half"), &file[..file.len() / 2]);
        lab.write(
            &format!("ssh/{index:02}.odd"),
            file.replace("\n-----END", "!\n-----END"),
        );
        lab.write("root@wrong.keys", &file);
        secrets.retain(|secret| secret.len() == 12 && !public.contains(secret.as_str()));
        for arguments in [
            &["ssh"][..],
            &["ssh", "--json"],
            &[
                "ssh",
                "--authorized",
                "root@wrong.keys",
                "--log",
                "root@wrong.keys",
            ],
        ] {
            let run = lab.run(arguments);
            assert_eq!(run.code, Some(1));
            for secret in &secrets {
                assert!(
                    !run.stdout.contains(secret.as_str()) && !run.stderr.contains(secret.as_str())
                );
            }
        }
    }
    assert!(secrets.len() > KINDS.len());
}

#[test]
fn a_hidden_key_is_told_by_its_public_file_or_named() {
    let lab = Lab::new();
    let fingerprint = lab.key(
        "ssh/work",
        &["-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "a secret"],
    );
    let key = lab.json(&[])["keys"][0].clone();
    assert_eq!(key["fingerprint"], fingerprint);
    assert!(has(&key, "told-by-pub"));

    std::fs::remove_file(lab.path("ssh/work.pub")).unwrap();
    let run = lab.run(&["ssh"]);
    assert_eq!(run.code, Some(1));
    assert!(run.stdout.contains("unknown"));
    assert!(run.stderr.contains("cannot tell which key ssh/work is"));
    assert_eq!(lab.run(&["ssh", "--check"]).code, Some(3));
}

#[test]
fn a_public_file_of_another_key_is_not_believed() {
    let lab = Lab::new();
    let fingerprint = lab.key("ssh/one", &["-t", "ed25519"]);
    lab.key("two", &["-t", "ed25519"]);
    lab.write("ssh/one.pub", lab.public("two"));
    let report = lab.json(&[]);
    assert_eq!(report["keys"][0]["fingerprint"], fingerprint);
    assert_eq!(report["keys"][0]["comment"], "");
    assert!(has(&report["keys"][0], "other-pub"));
    assert_eq!(report["keys"][1]["path"], "one.pub");
    assert_eq!(report["keys"][1]["private"], false);
}

#[test]
fn finds_twins_certificates_and_keys_in_other_places() {
    let lab = Lab::new();
    lab.key("ssh/a", &["-t", "ed25519"]);
    lab.write("ssh/deep/b", lab.read("ssh/a"));
    lab.mode("ssh/deep/b", 0o600);
    lab.key("ca", &["-t", "ed25519"]);
    lab.keygen(&[
        "-q",
        "-s",
        "ca",
        "-I",
        "me, myself",
        "-n",
        "root,ops",
        "-V",
        "20200101:20210101",
        "ssh/a.pub",
    ]);
    symlink(lab.path("ssh/deep"), lab.path("ssh/link")).unwrap();
    let run = lab.run(&["ssh"]);
    assert_eq!(run.code, Some(0));
    assert!(
        run.stdout
            .contains("certificate: \"me, myself\" for root, ops, until 20")
    );
    assert!(run.stdout.contains("deep/b"));
    assert!(run.stdout.contains("note: the same key as a\n"));
    assert!(
        run.stderr
            .contains("did not look in ssh/link: it is a link to a directory")
    );
}

#[test]
fn check_fails_only_for_what_is_weak() {
    let lab = Lab::new();
    lab.key("ssh/fine", &["-t", "ed25519"]);
    lab.key("ssh/medium", &["-t", "rsa", "-b", "2048"]);
    assert_eq!(lab.run(&["ssh", "--check"]).code, Some(0));
    lab.mode("ssh/fine", 0o644);
    let run = lab.run(&["ssh", "--check"]);
    assert_eq!(run.code, Some(1));
    assert!(
        run.stdout
            .contains("weak: other users can reach it, its mode is 644 and not 600")
    );
    assert_eq!(lab.run(&["ssh"]).code, Some(0));
    lab.mode("ssh/fine", 0o600);
    lab.key("short", &["-t", "rsa", "-b", "1024"]);
    let arguments = ["ssh", "--check", "--authorized", "root@web1=short.pub"];
    assert_eq!(lab.run(&arguments).code, Some(1));
}

#[test]
fn names_what_it_cannot_read() {
    let lab = Lab::new();
    for (arguments, expected) in [
        (&["nowhere"][..], "cannot read nowhere: No such file"),
        (
            &["ssh", "--log", "nowhere"],
            "cannot read nowhere: No such file",
        ),
        (
            &["ssh", "--log", "ssh"],
            "cannot read ssh: it is a directory",
        ),
        (
            &["ssh", "--authorized", "root@web1=nowhere"],
            "cannot read nowhere: No such file",
        ),
        (
            &["ssh", "--authorized", "root@web1=/dev/null"],
            "it is not a plain file",
        ),
    ] {
        let run = lab.run(arguments);
        assert_eq!(
            (run.code, run.stdout.as_str()),
            (Some(1), ""),
            "{arguments:?}"
        );
        assert!(
            run.stderr.contains(expected),
            "{arguments:?}: {}",
            run.stderr
        );
        let run = lab.run(&[arguments, &["--check"]].concat());
        assert_eq!(run.code, Some(3));
    }
    let run = lab.run(&["ssh"]);
    assert_eq!(
        (run.code, run.stderr.as_str()),
        (Some(0), "sshtidy: found no key in ssh\n")
    );
    lab.write("ssh/odd.pub", "nothing");
    symlink("gone", lab.path("ssh/broken")).unwrap();
    let run = lab.run(&["ssh"]);
    assert_eq!(run.code, Some(1));
    assert!(run.stderr.contains("found no public key in ssh/odd.pub"));
    assert!(run.stderr.contains("cannot read ssh/broken: No such file"));
}

#[test]
fn a_certificate_of_a_server_is_no_certificate_of_a_key() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("ca", &["-t", "ed25519"]);
    lab.keygen(&["-q", "-h", "-s", "ca", "-I", "web1", "ssh/key.pub"]);
    let run = lab.run(&["ssh"]);
    assert!(!run.stdout.contains("certificate"));
    assert!(
        run.stderr
            .contains("found no public key in ssh/key-cert.pub")
    );
}

#[test]
fn stops_at_too_many_files_and_too_large_ones() {
    let lab = Lab::new();
    for index in 0..10_050 {
        lab.write(&format!("ssh/{index}.pub"), "");
    }
    let run = lab.run(&["ssh"]);
    assert_eq!(run.code, Some(1));
    assert_eq!(
        run.stderr
            .matches("stopped in ssh after 10000 files")
            .count(),
        1
    );
    let read = run.stderr.matches("found no public key").count();
    assert_eq!(read, 10_000);

    let lab = Lab::new();
    lab.write("root@web1.keys", vec![b'\n'; (16 << 20) + 1]);
    let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr
            .contains("cannot read root@web1.keys: it is larger than 16 MiB")
    );
}
