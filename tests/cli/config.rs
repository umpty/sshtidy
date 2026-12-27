use crate::common::Lab;

#[test]
fn a_config_is_read_and_never_run() {
    let lab = Lab::new();
    lab.key("ssh/key", &["-t", "ed25519"]);
    lab.write(
        "ssh/config",
        "Host web1 web2\n  IdentityFile ~/.ssh/key\nMatch exec \"touch marker\"\n  IdentityFile ~/.ssh/key\n\
         Host gone\n  IdentityFile ~/.ssh/gone\n  IdentityFile /elsewhere/key\n  IdentityFile ~/.ssh/%h\n\
         Include more /etc/other\n",
    );
    lab.write(
        "ssh/more",
        format!(
            "Host web3\nIdentityFile {}\n",
            lab.path("ssh/key").display()
        ),
    );
    let run = lab.run(&[lab.path("ssh").to_str().unwrap()]);
    assert!(!lab.path("marker").exists());
    assert_eq!(run.code, Some(0));
    assert!(
        run.stdout
            .contains("  config: web1 web2, Match in line 3, web3\n"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("~/.ssh/gone  config line 6  gone\n"),
        "{}",
        run.stdout
    );
    for expected in [
        "did not look for /elsewhere/key: it is outside of the directory",
        "did not look for ~/.ssh/%h: it differs for each connection",
        "did not read the config /etc/other: it is outside of the directory",
    ] {
        assert!(run.stderr.contains(expected), "{}", run.stderr);
    }
    assert!(!run.stdout.contains("touch") && !run.stderr.contains("touch"));
}

#[test]
fn a_config_that_includes_itself_is_named() {
    let lab = Lab::new();
    lab.write("ssh/config", "Include config\n");
    let run = lab.run(&["ssh"]);
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr
            .contains("its includes go too deep or in a circle")
    );
}
