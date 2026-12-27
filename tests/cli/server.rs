use std::fs::{File, FileTimes};
use std::io::Write;
use std::time::{Duration, SystemTime};

use crate::common::{Lab, login};

/// 2026-12-28 at noon.
const DAY: u64 = 1_798_459_200;

fn date(lab: &Lab, path: &str) {
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(DAY);
    let file = File::options().append(true).open(lab.path(path)).unwrap();
    file.set_times(FileTimes::new().set_modified(time)).unwrap();
}

/// The rows of a key, with one space between the cells.
fn rows(output: &str) -> Vec<String> {
    let cells = |line: &str| line.split_whitespace().collect::<Vec<_>>().join(" ");
    output.lines().map(cells).collect()
}

fn has(output: &str, row: &str) -> bool {
    rows(output).iter().any(|line| line == row)
}

#[test]
fn joins_keys_accounts_and_logs() {
    let lab = Lab::new();
    let used = lab.key("ssh/used", &["-t", "ed25519"]);
    lab.key("ssh/idle", &["-t", "ed25519"]);
    lab.key("ssh/spare", &["-t", "ed25519"]);
    let stranger = lab.key("stranger", &["-t", "ed25519"]);
    let limited = format!("command=\"echo a, b\",no-pty {}", lab.public("ssh/idle"));
    lab.write(
        "deploy@web1.keys",
        [
            &lab.public("ssh/used")[..],
            &limited,
            &lab.public("stranger"),
        ]
        .concat(),
    );
    lab.write("root@web2.keys", lab.public("ssh/used"));
    lab.write(
        "auth.log",
        [
            "2026-09-01T01:00:00+00:00 web1 cron[1]: hello\n",
            &login("2026-12-20T01:00:00+00:00", "web1", "deploy", &used),
            &login("2026-12-21T01:00:00+00:00", "web1", "root", &used),
            &login("2026-12-22T01:00:00+00:00", "web1", "deploy", &stranger),
            "2026-12-28T01:00:00+00:00 web1 sshd[7]: Accepted password for deploy from ::1 port 1 ssh2\n",
        ]
        .concat(),
    );
    let arguments = [
        "-a",
        "deploy@web1.keys",
        "-a",
        "root@web2.keys",
        "-l",
        "auth.log",
    ];
    let run = lab.run(&[&["ssh"], &arguments[..]].concat());
    let note = "sshtidy: there is no log of sshd on web2, so nothing is known of its logins\n";
    assert_eq!((run.code, run.stderr.as_str()), (Some(0), note));
    for row in [
        "used ed25519 no 2026-12-20, auth.log line 2 deploy@web1",
        "no log root@web2",
        "2026-12-21, auth.log line 3 root@web1",
        "idle ed25519 no no proof on 5 of 119 days, 2026-09-01 to 2026-12-28 deploy@web1, limited by command no-pty",
        "note: 1 login to deploy@web1 without the name of a key, the last on 2026-12-28",
        "spare ed25519 no no proof on 5 of 119 days, 2026-09-01 to 2026-12-28 nothing seen",
        &format!("{stranger} ed25519 2026-12-22, auth.log line 4 deploy@web1"),
        "web1 2026-09-01 2026-12-28 5 of 119 3 1",
        "no line: 2026-09-02 to 2026-12-19, 2026-12-23 to 2026-12-27",
    ] {
        assert!(has(&run.stdout, row), "{row}\n{}", run.stdout);
    }
    assert!(!run.stdout.contains("echo a"));
    let report = lab.json(&arguments);
    let access = &report["keys"][2]["accounts"][0];
    assert_eq!(access["listed"], true);
    assert_eq!(access["last_used"]["from"], "192.0.2.7");
    assert_eq!(
        report["keys"][2]["accounts"][2]["listed"],
        serde_json::Value::Null
    );
    assert_eq!(report["elsewhere"][0]["comment"], "made up");
}

#[test]
fn a_log_that_starts_yesterday_does_not_make_a_key_unused() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/key"));
    lab.write(
        "log",
        "Dec 27 01:00:00 web1 sshd[1]: Server listening on :: port 22.\n",
    );
    date(&lab, "log");
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log"]);
    assert!(has(
        &run.stdout,
        "key ed25519 no no proof 2026-12-27 to 2026-12-27 root@web1"
    ));
    assert!(run.stdout.contains("the log has no years"));
    assert!(
        run.stderr
            .contains("the log of web1 has no login of any kind")
    );
    assert!(!run.stdout.contains("unused") && !run.stdout.contains("dead"));
}

#[test]
fn a_key_that_was_taken_from_its_account_is_shown_so() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    lab.key("other", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("other"));
    lab.write(
        "log",
        login("2026-12-20T01:00:00Z", "WEB1.example.com", "root", &key),
    );
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log"]);
    let row = "key ed25519 no 2026-12-20, log line 1 root@web1, not in its file";
    assert!(has(&run.stdout, row), "{}", run.stdout);
}

#[test]
fn keys_with_one_comment_are_not_mixed_up() {
    let lab = Lab::new();
    let one = lab.key("ssh/one", &["-t", "ed25519"]);
    lab.key("ssh/two", &["-t", "ed25519"]);
    lab.write("log", login("2026-12-20T01:00:00Z", "web1", "root", &one));
    let run = lab.run(&["ssh", "-l", "log"]);
    assert!(has(
        &run.stdout,
        "one ed25519 no 2026-12-20, log line 1 root@web1"
    ));
    assert!(has(
        &run.stdout,
        "two ed25519 no no proof 2026-12-20 to 2026-12-20 nothing seen"
    ));
}

#[test]
fn a_certificate_opens_the_accounts_of_its_authority() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    let authority = lab.key("ca", &["-t", "ed25519"]);
    lab.keygen(&[
        "-q",
        "-s",
        "ca",
        "-I",
        "me",
        "-n",
        "root",
        "-V",
        "20260101:20270601",
        "ssh/key.pub",
    ]);
    let line = format!("cert-authority {}", lab.public("ca"));
    lab.write("root@web1.keys", &line);
    lab.write("deploy@web1.keys", &line);
    let logged = login("2026-12-20T01:00:00Z", "web1", "root", &key)
        .replace("ED25519 ", "ED25519-CERT ")
        .replace('\n', &format!(" ID me (serial 0) CA ED25519 {authority}\n"));
    lab.write("log", logged);
    let run = lab.run(&[
        "ssh",
        "-a",
        "root@web1.keys",
        "-a",
        "deploy@web1.keys",
        "-l",
        "log",
    ]);
    let rows = rows(&run.stdout);
    assert!(
        rows[1].starts_with(
            "key ed25519 no 2026-12-20, log line 1 root@web1, by certificate, until 2027-0"
        ),
        "{rows:?}"
    );
    assert!(
        rows[2].starts_with("certificate: me for root, until 2027-0"),
        "{rows:?}"
    );
    assert!(
        run.stdout
            .contains("deploy@web1, for the keys it certifies")
    );
}

#[test]
fn reads_packed_logs_and_standard_input() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    let line = login("Dec 20 01:00:00", "web1", "root", &key);
    let mut packed = flate2::GzBuilder::new().mtime(1_735_000_000).write(
        File::create(lab.path("auth.log.2.gz")).unwrap(),
        flate2::Compression::fast(),
    );
    packed.write_all(line.as_bytes()).unwrap();
    packed.finish().unwrap();
    let report = lab.json(&["-l", "auth.log.2.gz"]);
    assert_eq!(
        report["keys"][0]["accounts"][0]["last_used"]["time"],
        "2024-12-20T01:00:00"
    );
    assert_eq!(report["logs"][0]["year_guessed"], true);

    let line = login("2026-12-20T01:00:00+0100", "web1", "root", &key);
    let run = lab.run_with_input(&["ssh", "-l", "box=-"], &line);
    assert!(
        run.stdout
            .contains("2026-12-20, \"standard input\" line 1  root@box"),
        "{}",
        run.stdout
    );
}

#[test]
fn logins_that_cannot_be_compared_change_the_exit_code() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    let line = login("Dec 20 01:00:00", "web1", "root", &key);
    for (log, expected) in [
        (
            line.replace("SHA256:", "MD5:"),
            "cannot compare 1 login in log, the first in line 1",
        ),
        (
            line.replace("Dec 20 01:00:00 ", "<38>1 "),
            "cannot read 1 login with a key in log",
        ),
        (
            [
                line.replace("Dec 20", "Dec  1").as_str(),
                "Nov  1 01:00:00 web1 a: b\n",
            ]
            .concat(),
            "the days jump at line 2",
        ),
    ] {
        lab.write("log", log);
        let run = lab.run(&["ssh", "-l", "log"]);
        assert_eq!(run.code, Some(1), "{expected}");
        assert!(run.stderr.contains(expected), "{}", run.stderr);
        assert_eq!(lab.run(&["ssh", "-l", "log", "--check"]).code, Some(3));
    }
    lab.write("log", "Dec 20 01:00:00 web1 cron[1]: hello\n");
    let run = lab.run(&["ssh", "-l", "log"]);
    assert!(
        run.stderr
            .contains("log has no line of sshd, so it proves nothing")
    );
    assert!(run.stdout.contains("no log"));
}

#[test]
fn a_login_by_certificate_does_not_prove_the_line_of_the_key() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    let authority = lab.key("ca", &["-t", "ed25519"]);
    lab.write("root@web1.keys", lab.public("ssh/key"));
    let logged = login("2026-12-20T01:00:00Z", "web1", "root", &key)
        .replace("ED25519 ", "ED25519-CERT ")
        .replace('\n', &format!(" ID me (serial 0) CA ED25519 {authority}\n"));
    lab.write("log", logged);
    let run = lab.run(&["ssh", "-a", "root@web1.keys", "-l", "log"]);
    for row in [
        "key ed25519 no no proof 2026-12-20 to 2026-12-20 root@web1",
        "2026-12-20, log line 1 root@web1, by certificate",
    ] {
        assert!(has(&run.stdout, row), "{}", run.stdout);
    }
}

#[test]
fn a_key_without_a_login_is_told_the_days_that_all_logs_share() {
    let lab = Lab::new();
    let key = lab.key("stranger", &["-t", "ed25519"]);
    lab.key("ssh/key", &["-t", "ed25519"]);
    let log = |host: &str, days: &[u8]| {
        let line = |day: &u8| login(&format!("2026-12-{day:02}T01:00:00Z"), host, "root", &key);
        days.iter().map(line).collect::<String>()
    };
    lab.write("one", log("web1", &[1, 2, 3, 5]));
    lab.write("two", log("web2", &[3, 4, 5, 8]));
    lab.write("three", log("web3", &[7, 8]));
    let run = lab.run(&["ssh", "-l", "one", "-l", "two"]);
    let row = "key ed25519 no no proof on 2 of 3 days, 2026-12-03 to 2026-12-05 nothing seen";
    assert!(has(&run.stdout, row), "{}", run.stdout);
    let run = lab.run(&["ssh", "-l", "one", "-l", "three"]);
    assert!(
        has(&run.stdout, "key ed25519 no unclear nothing seen"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_packed_log_is_not_later_than_its_file() {
    let lab = Lab::new();
    let key = lab.key("ssh/key", &["-t", "ed25519"]);
    let mut packed = flate2::GzBuilder::new().mtime(2_000_000_000).write(
        File::create(lab.path("log.gz")).unwrap(),
        flate2::Compression::fast(),
    );
    packed
        .write_all(login("Dec 20 01:00:00", "web1", "root", &key).as_bytes())
        .unwrap();
    packed.finish().unwrap();
    date(&lab, "log.gz");
    let run = lab.run(&["ssh", "-l", "log.gz"]);
    assert!(has(
        &run.stdout,
        "key ed25519 no 2026-12-20, log.gz line 1 root@web1"
    ));
}

#[test]
fn reads_what_a_command_writes() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    let script = "\"$0\" ssh --authorized root@web1=<(cat ssh/key.pub)";
    let mut command = std::process::Command::new("bash");
    command.args(["-c", script, env!("CARGO_BIN_EXE_sshtidy")]);
    let output = command.current_dir(lab.path("")).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(has(&stdout, "key ed25519 no no log root@web1"), "{stdout}");
}
