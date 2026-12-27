use crate::common::Lab;

#[test]
fn prints_the_version() {
    let run = Lab::new().run(&["--version"]);
    assert_eq!(
        run.stdout,
        format!("sshtidy {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(run.code, Some(0));
}

#[test]
fn help_describes_every_option() {
    let lab = Lab::new();
    let mut command = lab.command(&["--help"]);
    let output = command.env("COLUMNS", "80").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    insta::assert_snapshot!(String::from_utf8(output.stdout).unwrap());
}

#[test]
fn prints_completions_and_the_manual_page() {
    let lab = Lab::new();
    for (arguments, expected) in [
        (&["--completions", "bash"][..], "--authorized"),
        (&["--completions", "zsh"], "--authorized"),
        (&["--completions", "fish"], "authorized"),
        (&["--man"], "\\-\\-authorized"),
    ] {
        let run = lab.run(arguments);
        assert_eq!((run.code, run.stderr.as_str()), (Some(0), ""));
        assert!(
            run.stdout.contains(expected),
            "{arguments:?}: {}",
            run.stdout
        );
    }
}

#[test]
fn refuses_wrong_usage() {
    let lab = Lab::new();
    for (arguments, expected) in [
        (&[][..], "<DIRECTORY>"),
        (&["ssh", "--nope"], "--nope"),
        (&["ssh", "--authorize", "x"], "--authorized"),
        (
            &["ssh", "--authorized", "authorized_keys"],
            "deploy@web1=FILE",
        ),
        (&["ssh", "--authorized", "-"], "deploy@web1=FILE"),
        (&["ssh", "--authorized", "web1.keys"], "deploy@web1=FILE"),
        (&["ssh", "--authorized", "web1=x"], "deploy@web1=FILE"),
        (&["ssh", "--authorized", "two words"], "deploy@web1=FILE"),
        (&["ssh", "--authorized", "web1="], "the file is missing"),
        (&["ssh", "--log", "root@web1=x"], "its name is HOST"),
        (
            &["ssh", "--log", "-", "--authorized", "root@web1=-"],
            "only once",
        ),
        (&["ssh", "--man"], "cannot be used"),
        (&["ssh", "\u{1b}[31m"], "\\u{1b}[31m"),
    ] {
        let run = lab.run(arguments);
        assert_eq!(
            (run.code, run.stdout.as_str()),
            (Some(2), ""),
            "{arguments:?}"
        );
        assert!(
            run.stderr.contains(expected),
            "{arguments:?}: {}",
            run.stderr
        );
        assert!(
            run.stderr.contains("Usage: "),
            "{arguments:?}: {}",
            run.stderr
        );
    }
}
