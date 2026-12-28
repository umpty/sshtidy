//! Ways in which an answer once made a key look unused, or safer than it is.

use serde_json::Value;

use crate::common::{Lab, Run, login};

fn has(run: &Run, part: &str) -> bool {
    let line = |line: &str| line.split_whitespace().collect::<Vec<_>>().join(" ");
    run.stdout.lines().any(|text| line(text).contains(part))
}

fn password(time: &str, host: &str, user: &str) -> String {
    format!("{time} {host} sshd[7]: Accepted password for {user} from 192.0.2.7 port 9 ssh2\n")
}

fn signed(line: &str, authority: &str) -> String {
    line.replace("ED25519 ", "ED25519-CERT ")
        .replace('\n', &format!(" ID me (serial 0) CA ED25519 {authority}\n"))
}

fn accounts<'a>(report: &'a Value, path: &str) -> &'a Vec<Value> {
    let keys = report["keys"].as_array().expect("a list");
    let key = keys.iter().find(|key| key["path"] == path);
    key.expect("the key")["accounts"]
        .as_array()
        .expect("a list")
}

#[test]
fn a_login_by_certificate_uses_its_authority() {
    let lab = Lab::new();
    let authority = lab.key("ssh/ca", &["-t", "ed25519"]);
    let key = lab.key("user", &["-t", "ed25519"]);
    let line = |day: &str, user: &str| {
        signed(
            &login(&format!("{day}T01:00:00Z"), "web1", user, &key),
            &authority,
        )
    };
    let log = [
        line("2026-12-19", "root"),
        line("2026-12-20", "root"),
        line("2026-12-18", "ops"),
    ];
    lab.write("log", log.concat());
    lab.write(
        "root@web1.keys",
        format!("cert-authority {}", lab.public("ssh/ca")),
    );
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log"]);
    assert!(has(
        &run,
        "ca ed25519 no 2026-12-20, log line 2 root@web1, for the keys it certifies"
    ));
    assert!(has(
        &run,
        "2026-12-18, log line 3 ops@web1, for the keys it certifies"
    ));
    assert!(!run.stdout.contains("no proof"), "{}", run.stdout);
    let report = lab.json(&["-a", "root@web1.keys", "-l", "log"]);
    assert_eq!(accounts(&report, "ca")[0]["last_used"]["logins"], 2);
    // With TrustedUserCAKeys no file of an account names the authority.
    let run = lab.run(&["ssh", "-l", "log"]);
    assert!(has(
        &run,
        "ca ed25519 no 2026-12-20, log line 2 root@web1, for the keys it certifies"
    ));
}

#[test]
fn a_login_by_key_does_not_use_an_authority() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("ca", &["-t", "ed25519"]);
    let lines = [
        lab.public("ssh/key"),
        format!("cert-authority {}", lab.public("ca")),
    ];
    lab.write("root@web1.keys", lines.concat());
    lab.write("log", login("2026-12-20T01:00:00Z", "web1", "root", &key));
    let report = lab.json(&["-a", "root@web1.keys", "-l", "log"]);
    assert_eq!(accounts(&report, "key").len(), 1);
    assert!(report["elsewhere"][0]["accounts"][0]["no_proof"].is_object());
}

#[test]
fn an_authority_that_only_a_log_shows_is_listed() {
    let lab = Lab::new();
    let authority = lab.key("ca", &["-t", "ed25519"]);
    let key = lab.key("ssh/user", &["-t", "ed25519"]);
    lab.write(
        "log",
        signed(
            &login("2026-12-20T01:00:00Z", "web1", "root", &key),
            &authority,
        ),
    );
    let run = lab.run(&["ssh", "-l", "log"]);
    assert!(has(
        &run,
        &format!("{authority} ed25519 2026-12-20, log line 1 root@web1, for the keys")
    ));
}

#[test]
fn every_line_that_lists_a_key_is_shown() {
    let lab = Lab::new();
    let fingerprint = lab.key("ssh/key", &["-t", "ed25519"]);
    let key = lab.public("ssh/key");
    lab.write(
        "root@web1.keys",
        format!("expiry-time=\"20200101\",command=\"x\" {key}from=\"192.0.2.7\",restrict {key}{key}{key}"),
    );
    lab.write(
        "log",
        login("2026-12-20T01:00:00Z", "web1", "root", &fingerprint),
    );
    let report = lab.json(&["-a", "root@web1.keys", "-l", "log"]);
    let rows = accounts(&report, "key");
    let lines: Vec<_> = rows
        .iter()
        .map(|row| row["line"].as_u64().unwrap())
        .collect();
    assert_eq!(lines, [1, 2, 3]);
    assert_eq!(rows[0]["refused"], "expired on 2020-01-01");
    assert_eq!(rows[2]["limits"], Value::Array(Vec::new()));
    assert!(rows.iter().all(|row| row["last_used"]["line"] == 1));
}

#[test]
fn later_logins_without_a_key_are_told_with_a_used_key() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/key"));
    let used = login("2026-01-05T01:00:00Z", "web1", "root", &key);
    let later = password("2026-12-05T01:00:00Z", "web1", "root");
    lab.write("log", [&used[..], &later, &later].concat());
    let note = "note: 2 logins to root@web1 without the name of a key, the last on 2026-12-05";
    for arguments in [
        &["ssh", "-l", "log"][..],
        &["ssh", "-a", "root@web1.keys", "-l", "log"],
    ] {
        assert!(has(&lab.run(arguments), note));
    }
    let report = lab.json(&["-a", "root@web1.keys", "-l", "log"]);
    assert_eq!(accounts(&report, "key")[0]["other_logins"]["count"], 2);
    // Earlier ones cannot hide a later use.
    let earlier = password("2025-12-05T01:00:00Z", "web1", "root");
    lab.write("log", [&earlier[..], &used].concat());
    assert!(!has(
        &lab.run(&["ssh", "-l", "log"]),
        "without the name of a key"
    ));
}

#[test]
fn a_key_under_another_name_of_its_kind_opens_the_account() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "rsa", "-b", "2048"]);
    let public = lab.public("ssh/key").replacen("ssh-rsa", "rsa-sha2-512", 1);
    lab.write("root@web1.keys", public);
    lab.write("log", login("2026-12-20T01:00:00Z", "web1", "root", &key));
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log"]);
    assert_eq!((run.code, run.stderr.as_str()), (Some(0), ""));
    assert!(!run.stdout.contains("not in its file"), "{}", run.stdout);
}

#[test]
fn a_line_that_is_not_understood_changes_the_exit_code() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    let key = lab.public("ssh/key");
    for (line, expected) in [
        (
            key.replacen("ssh-ed25519", "ssh-new", 1),
            "cannot read the key in 1 line",
        ),
        (
            format!("no-ptty {key}"),
            "cannot read the options in 1 line",
        ),
    ] {
        lab.write("root@web1.keys", line);
        let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
        assert_eq!(run.code, Some(1));
        assert!(run.stderr.contains(expected), "{}", run.stderr);
        assert_eq!(
            lab.run(&["ssh", "-a", "root@web1.keys", "--check"]).code,
            Some(3)
        );
    }
    lab.write("root@web1.keys", "hello\n");
    let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
    assert_eq!(run.code, Some(0));
    assert!(
        run.stderr
            .contains("there is no key in 1 line of root@web1.keys")
    );
}

#[test]
fn a_login_is_not_credited_to_a_server_of_the_same_short_name() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.write("root@web1.prod.example.keys", lab.public("ssh/key"));
    lab.write("root@web1.dev.example.keys", lab.public("ssh/key"));
    lab.write("prod.log", password("2026-12-20T01:00:00Z", "web1", "ops"));
    lab.write(
        "dev.log",
        login("2026-12-20T01:00:00Z", "web1", "root", &key),
    );
    let files = [
        "ssh",
        "-a",
        "root@web1.prod.example.keys",
        "-a",
        "root@web1.dev.example.keys",
    ];
    let run = lab.run(&[&files[..], &["-l", "prod.log", "-l", "dev.log"]].concat());
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr
            .contains("web1 in the log can be web1.dev.example or web1.prod.example")
    );
    assert!(has(&run, "no log root@web1.prod.example"), "{}", run.stdout);
    let logs = [
        "-l",
        "web1.prod.example=prod.log",
        "-l",
        "web1.dev.example=dev.log",
    ];
    let run = lab.run(&[&files[..], &logs].concat());
    assert_eq!((run.code, run.stderr.as_str()), (Some(0), ""));
    assert!(has(
        &run,
        "no proof 2026-12-20 to 2026-12-20 root@web1.prod.example"
    ));
    assert!(has(
        &run,
        "2026-12-20, dev.log line 1 root@web1.dev.example"
    ));
}

#[test]
fn a_log_of_several_servers_keeps_their_names() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/key"));
    lab.write("root@web2.keys", lab.public("ssh/key"));
    let other = password("2026-12-20T01:00:00Z", "web1", "ops");
    let used = login("2026-12-20T02:00:00Z", "web2", "root", &key);
    lab.write("log", [&other[..], &used].concat());
    let both = [
        "ssh",
        "-a",
        "root@web1.keys",
        "-a",
        "root@web2.keys",
        "-l",
        "web1=log",
    ];
    let run = lab.run(&both);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        run.stderr
            .contains("log is also a log of web2, which keeps its own name")
    );
    assert!(
        has(&run, "no proof 2026-12-20 to 2026-12-20 root@web1"),
        "{}",
        run.stdout
    );
    assert!(has(&run, "2026-12-20, log line 2 root@web2"));
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "web3=log"]);
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr
            .contains("log of web1, web2 and has no line of web3"),
        "{}",
        run.stderr
    );
}

#[test]
fn the_only_server_with_logins_is_not_renamed_to_another() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/key"));
    lab.write("root@web2.example.keys", lab.public("ssh/key"));
    let used = login("2026-12-20T02:00:00Z", "web2", "root", &key);
    let quiet = "2026-12-20T01:00:00Z web1 cron[1]: hello\n";
    let both = [
        "ssh",
        "-a",
        "root@web1.keys",
        "-a",
        "root@web2.example.keys",
        "-l",
        "web1=log",
    ];
    for (log, code) in [([quiet, &used].concat(), 0), (used.clone(), 1)] {
        lab.write("log", log);
        let run = lab.run(&both);
        assert_eq!(run.code, Some(code), "{}", run.stderr);
        assert!(has(&run, "no log root@web1"), "{}", run.stdout);
        assert!(!run.stderr.contains("on web2"), "{}", run.stderr);
        let report = lab.json(&both[1..]);
        let row = &accounts(&report, "key")[1];
        assert_eq!(
            (&row["host"], &row["last_used"]["logins"]),
            (&"web2.example".into(), &1.into())
        );
    }
    // The name was given to tell two servers with one short name apart.
    lab.write("root@web2.other.keys", lab.public("ssh/key"));
    let files = [
        "ssh",
        "-a",
        "root@web2.example.keys",
        "-a",
        "root@web2.other.keys",
    ];
    let run = lab.run(&[&files[..], &["-l", "web2.other=log"]].concat());
    assert!(
        has(&run, "2026-12-20, log line 1 root@web2.other"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_server_that_was_renamed_leaves_no_certain_answer() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/key"));
    let before = login("2026-12-19T02:00:00Z", "old", "root", &key);
    let after = password("2026-12-20T01:00:00Z", "web1", "ops");
    lab.write("log", [&before[..], &after].concat());
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "web1=log"]);
    assert_eq!(run.code, Some(1));
    assert!(
        has(&run, "unclear 2026-12-20 to 2026-12-20 root@web1"),
        "{}",
        run.stdout
    );
    assert!(
        run.stderr
            .contains("log of old, which can be web1 under another name")
    );
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        has(&run, "no proof 2026-12-20 to 2026-12-20 root@web1"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_short_name_does_not_make_two_servers_one() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    let line = |host: &str| password("2026-12-20T01:00:00Z", host, "ops");
    lab.write("log", [line("web1.a"), line("web1.b")].concat());
    let run = lab.run(&["ssh", "-l", "web1=log"]);
    assert_eq!(run.code, Some(1));
    assert!(
        has(&run, "web1.a 2026-12-20") && has(&run, "web1.b 2026-12-20"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_line_that_names_no_server_is_a_doubt_about_all() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/key"));
    let odd = login("20 December", "web1", "root", &key);
    lab.write(
        "log",
        [password("2026-12-20T01:00:00Z", "web1", "ops"), odd].concat(),
    );
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log"]);
    assert_eq!(run.code, Some(1));
    assert!(
        has(&run, "unclear 2026-12-20 to 2026-12-20 root@web1"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_doubt_is_about_one_server() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/key"));
    lab.write("root@web2.keys", lab.public("ssh/key"));
    let [one, two] = ["web1", "web2"].map(|host| password("2026-12-20T01:00:00Z", host, "ops"));
    let odd = two.replace("Accepted password", "Accepted publickey");
    lab.write("log", [&one[..], &two, &odd].concat());
    let run = lab.run(&[
        "ssh",
        "-a",
        "root@web1.keys",
        "-a",
        "root@web2.keys",
        "-l",
        "log",
    ]);
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr.contains("cannot compare 1 login to web2 in log"),
        "{}",
        run.stderr
    );
    assert!(
        has(&run, "no proof 2026-12-20 to 2026-12-20 root@web1"),
        "{}",
        run.stdout
    );
    assert!(
        has(&run, "unclear 2026-12-20 to 2026-12-20 root@web2"),
        "{}",
        run.stdout
    );
}

#[test]
fn files_that_count_as_one_server_are_told() {
    let lab = Lab::new();
    for file in ["one", "two"] {
        lab.write(file, password("2026-12-20T01:00:00Z", "web1", "ops"));
    }
    let note = "2 logs count as one server, because each calls itself web1";
    let run = lab.run(&["ssh", "-l", "one", "-l", "two"]);
    assert_eq!(run.code, Some(0));
    assert!(run.stderr.contains(note), "{}", run.stderr);
    let run = lab.run(&["ssh", "-l", "web1=one", "-l", "web1=two"]);
    assert!(!run.stderr.contains(note), "{}", run.stderr);
}

#[test]
fn an_opened_session_without_a_login_is_told() {
    let lab = Lab::new();
    let key = lab.key("ssh/used", &["-t", "ed25519"]);
    lab.key("ssh/quiet", &["-t", "ed25519"]);
    let keys = [lab.public("ssh/used"), lab.public("ssh/quiet")];
    lab.write("root@web1.keys", keys.concat());
    let session = |process: u32| {
        format!(
            "2026-12-20T01:00:00Z web1 sshd-session[{process}]: pam_unix(sshd:session): session \
             opened for user root(uid=0) by root(uid=0)\n"
        )
    };
    let used = login("2026-12-20T01:00:00Z", "web1", "root", &key);
    let note = "1 login to root@web1 without the name of a key";
    for (log, is_told) in [
        ([&used[..], &session(7)].concat(), false),
        ([&used[..], &session(7), &session(8)].concat(), true),
    ] {
        lab.write("log", log);
        let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log"]);
        assert_eq!(run.code, Some(0));
        assert_eq!(run.stdout.contains(note), is_told, "{}", run.stdout);
    }
}

#[test]
fn a_log_without_any_login_proves_nothing() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("ssh/spare", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/key"));
    lab.write(
        "log",
        "2026-12-20T01:00:00Z web1 sshd[1]: error: something\n",
    );
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log"]);
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr
            .contains("the log of web1 has no login of any kind")
    );
    assert!(
        has(&run, "unclear 2026-12-20 to 2026-12-20 root@web1"),
        "{}",
        run.stdout
    );
    assert!(
        has(&run, "unclear 2026-12-20 to 2026-12-20 nothing seen"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_quiet_server_that_nobody_asked_about_is_only_a_note() {
    let lab = Lab::new();
    let key = lab.key("ssh/used", &["-t", "ed25519"]);
    lab.key("ssh/spare", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/used"));
    lab.write("root@nas1.keys", lab.public("ssh/used"));
    let start = |host: &str| {
        format!("2026-12-20T01:00:00Z {host} sshd[1]: Server listening on :: port 22.\n")
    };
    let used = login("2026-12-20T02:00:00Z", "web1", "root", &key);
    lab.write("log", [start("nas1"), start("printer1"), used].concat());
    let web = ["ssh", "-l", "log", "-a", "root@web1.keys"];
    for arguments in [&web[..3], &web] {
        let run = lab.run(arguments);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        for host in ["nas1", "printer1"] {
            let note = format!("the log of {host} has no login of any kind");
            assert!(run.stderr.contains(&note), "{}", run.stderr);
        }
        let row = "unclear 2026-12-20 to 2026-12-20 nothing seen";
        assert!(has(&run, row), "{}", run.stdout);
        assert_eq!(lab.run(&[arguments, &["--check"]].concat()).code, Some(0));
    }
    let both = [&web[..], &["-a", "root@nas1.keys"]].concat();
    let run = lab.run(&both);
    assert_eq!(run.code, Some(1));
    assert!(
        has(&run, "unclear 2026-12-20 to 2026-12-20 root@nas1"),
        "{}",
        run.stdout
    );
    assert_eq!(lab.run(&[&both[..], &["--check"]].concat()).code, Some(3));
}

#[test]
fn what_only_the_server_can_judge_is_not_called_refused() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    let public = lab.public("ssh/key");
    for (options, expected, code) in [
        (
            "permitopen=\"localhost:http\",permitopen=\"localhost/22\"",
            "limited by permitopen",
            0,
        ),
        ("tunnel=\"ANY\"", "root@web1", 0),
        (
            "permitopen=\"db:made-up\"",
            "limited by permitopen, unclear: what permitopen says depends on the server",
            1,
        ),
        (
            "permitopen=\"db:made-up\",tunnel=\"x\"",
            "permitopen, refused: wrong tunnel",
            0,
        ),
    ] {
        lab.write("root@web1.keys", format!("{options} {public}"));
        let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
        assert_eq!(run.code, Some(code), "{options}");
        assert!(has(&run, expected), "{}", run.stdout);
        assert_eq!(
            run.stdout.contains("refused"),
            expected.contains("refused"),
            "{options}"
        );
    }
    lab.write(
        "root@web1.keys",
        format!("permitopen=\"db:made-up\",tunnel=\"x\" {public}"),
    );
    let report = lab.json(&["-a", "root@web1.keys"]);
    assert_eq!(accounts(&report, "key")[0]["unclear"], Value::Null);
    let long = format!("from=\"{}\" {public}", "192.0.2.7,".repeat(900));
    lab.write("root@web1.keys", long);
    let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
    assert!(
        has(&run, "unclear: the line is longer than some versions take"),
        "{}",
        run.stdout
    );
}

#[test]
fn every_day_without_a_line_is_told() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    let day = |day: u8| password(&format!("2026-12-{day:02}T01:00:00Z"), "web1", "ops");
    lab.write("log", [1, 2, 3, 10, 12].map(day).concat());
    let run = lab.run(&["ssh", "-l", "log"]);
    assert!(has(
        &run,
        "no proof on 5 of 12 days, 2026-12-01 to 2026-12-12"
    ));
    assert!(has(&run, "no line: 2026-12-04 to 2026-12-09, 2026-12-11"));
    lab.write(
        "log",
        (0..12).map(|index| day(index * 2 + 1)).collect::<String>(),
    );
    assert!(has(
        &lab.run(&["ssh", "-l", "log"]),
        "and 1 more times, which --json has"
    ));
}

#[test]
fn what_sshd_refuses_is_not_shown_as_open() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("ca", &["-t", "ed25519"]);
    lab.keygen(&[
        "-q",
        "-s",
        "ca",
        "-I",
        "me",
        "-n",
        "root",
        "-V",
        "20180101:20190101",
        "ssh/key.pub",
    ]);
    let (public, authority) = (lab.public("ssh/key"), lab.public("ca"));
    for (line, expected) in [
        (
            format!("no-ptty {public}"),
            "root@web1, refused: unknown option no-ptty",
        ),
        (
            format!("expiry-time=\"20200101\" {public}"),
            "root@web1, refused: expired on 2020-01-01",
        ),
        (
            format!("expiry-time=\"ZZZZZZZZ\" {public}"),
            "root@web1, refused: wrong expiry-time",
        ),
        (
            format!("cert-authority {authority}"),
            "root@web1, by certificate, refused: its certificate ended on 201",
        ),
    ] {
        lab.write("root@web1.keys", line);
        let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
        assert!(has(&run, expected), "{expected}\n{}", run.stdout);
    }
    lab.write(
        "root@web1.keys",
        format!("expiry-time=\"29990101\" {public}"),
    );
    lab.write("log", login("2026-12-20T01:00:00Z", "web1", "root", &key));
    let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
    assert!(has(&run, "root@web1, until 2999-01-01"));
}

#[test]
fn a_certificate_that_starts_later_is_refused() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("ca", &["-t", "ed25519"]);
    lab.keygen(&[
        "-q",
        "-s",
        "ca",
        "-I",
        "me",
        "-n",
        "root",
        "-V",
        "20900102:20910101",
        "ssh/key.pub",
    ]);
    lab.write(
        "root@web1.keys",
        format!("cert-authority {}", lab.public("ca")),
    );
    let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
    assert!(
        has(&run, "refused: its certificate starts on 2090-01-0"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_server_without_a_log_is_named() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("other", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("other"));
    lab.write("root@web2.keys", lab.public("other"));
    lab.write("log", password("2026-12-20T01:00:00Z", "web1", "ops"));
    let run = lab.run(&[
        "ssh",
        "-a",
        "root@web1.keys",
        "-a",
        "root@web2.keys",
        "-l",
        "log",
    ]);
    assert!(run.stderr.contains("there is no log of sshd on web2"));
    assert!(!run.stderr.contains("on web1"));
}

#[test]
fn limits_say_what_is_given_back_and_what_a_certificate_takes() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("ca", &["-t", "ed25519"]);
    lab.keygen(&[
        "-q",
        "-s",
        "ca",
        "-I",
        "me",
        "-n",
        "root",
        "-O",
        "force-command=a secret",
        "-O",
        "source-address=192.0.2.0/24",
        "-O",
        "no-pty",
        "ssh/key.pub",
    ]);
    let (public, authority) = (lab.public("ssh/key"), lab.public("ca"));
    for (line, expected) in [
        (
            format!("restrict,pty,port-forwarding {public}"),
            "root@web1, limited by restrict, allows port-forwarding pty",
        ),
        (
            format!("No-X11-Forwarding {public}"),
            "root@web1, limited by no-x11-forwarding",
        ),
        (
            format!("cert-authority {authority}"),
            "root@web1, by certificate, limited by force-command source-address no-pty",
        ),
        (
            format!("cert-authority,command=\"other\" {authority}"),
            "refused: its certificate has another command",
        ),
    ] {
        lab.write("root@web1.keys", line);
        let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
        assert!(has(&run, expected), "{expected}\n{}", run.stdout);
        assert!(!run.stdout.contains("a secret"));
    }
}

#[test]
fn an_unknown_option_of_a_certificate_changes_the_exit_code() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("ca", &["-t", "ed25519"]);
    let option = "critical:made-up=x";
    lab.keygen(&[
        "-q",
        "-s",
        "ca",
        "-I",
        "me",
        "-n",
        "root",
        "-O",
        option,
        "ssh/key.pub",
    ]);
    lab.write(
        "root@web1.keys",
        format!("cert-authority {}", lab.public("ca")),
    );
    let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr
            .contains("cannot read every option of the certificate me")
    );
    assert!(
        has(&run, "refused: unknown option of its certificate"),
        "{}",
        run.stdout
    );
}

#[test]
fn the_earlier_of_two_ends_counts() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("ca", &["-t", "ed25519"]);
    lab.keygen(&[
        "-q",
        "-s",
        "ca",
        "-I",
        "me",
        "-n",
        "root",
        "-V",
        "20200101:20700601",
        "ssh/key.pub",
    ]);
    for (end, expected) in [
        ("20690101", "until 2069-01-01"),
        ("20800101", "until 2070-0"),
    ] {
        let line = format!("cert-authority,expiry-time=\"{end}\" {}", lab.public("ca"));
        lab.write("root@web1.keys", line);
        let run = lab.run(&["ssh", "-a", "root@web1.keys"]);
        assert!(
            has(&run, &format!("root@web1, by certificate, {expected}")),
            "{}",
            run.stdout
        );
    }
}

#[test]
fn the_last_login_is_found_over_time_zones() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.write(
        "early",
        login("2026-12-20T09:00:00+09:00", "web1", "root", &key),
    );
    lab.write(
        "late",
        login("2026-12-20T05:00:00+00:00", "web1", "root", &key),
    );
    for order in [["early", "late"], ["late", "early"]] {
        let report = lab.json(&["-l", order[0], "-l", order[1]]);
        assert_eq!(
            accounts(&report, "ssh/key".trim_start_matches("ssh/"))[0]["last_used"]["log"],
            "late"
        );
    }
}

#[test]
fn what_could_hide_a_login_makes_the_answer_unclear() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("ssh/spare", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/key"));
    let known = password("2026-12-20T01:00:00Z", "web1", "ops");
    let line = login("2026-12-20T01:00:00Z", "web1", "root", &key);
    for (hidden, is_message) in [
        (
            line.replace("sshd-session[7]", "mysshd[7]"),
            "cannot read 1 login",
        ),
        (line.replace("SHA256:", "MD5:"), "cannot compare 1 login"),
    ] {
        lab.write("log", [&known[..], &hidden].concat());
        let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log"]);
        assert_eq!(run.code, Some(1));
        assert!(run.stderr.contains(is_message), "{}", run.stderr);
        assert!(
            has(&run, "unclear 2026-12-20 to 2026-12-20 root@web1"),
            "{}",
            run.stdout
        );
    }
    lab.write("log", &known);
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log", "-l", "gone"]);
    let spare = "spare ed25519 no unclear 2026-12-20 to 2026-12-20 nothing seen";
    assert!(has(&run, spare), "{}", run.stdout);
    assert!(
        has(&run, "unclear 2026-12-20 to 2026-12-20 root@web1"),
        "{}",
        run.stdout
    );
    let run = lab.run(&[
        "ssh",
        "-a",
        "root@web1.keys",
        "-l",
        "log",
        "-l",
        "web2=gone",
    ]);
    assert!(
        has(&run, "no proof 2026-12-20 to 2026-12-20 root@web1"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_private_key_without_its_first_line_is_named() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    let key = lab.read("ssh/key");
    lab.write("ssh/rest", key.split_once('\n').unwrap().1);
    let run = lab.run(&["ssh"]);
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr
            .contains("cannot use ssh/rest: the private key misses its first line")
    );
}

#[cfg(target_os = "macos")]
#[test]
fn an_access_control_list_can_open_a_key() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    for (rule, code) in [("everyone deny write", 0), ("everyone allow read", 1)] {
        let mut chmod = std::process::Command::new("/bin/chmod");
        chmod.args(["+a", rule]).arg(lab.path("ssh/key"));
        assert!(chmod.status().unwrap().success());
        assert_eq!(lab.run(&["ssh", "--check"]).code, Some(code), "{rule}");
    }
    let run = lab.run(&["ssh"]);
    assert!(
        run.stdout
            .contains("weak: other users can reach it through its access control list")
    );
}
