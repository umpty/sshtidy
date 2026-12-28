<img src=".github/logo.svg" width="72" height="72" alt="">

# sshtidy

Shows which SSH keys still open an account, which show no sign of use and which are weak.

Not released yet.

## Install and update

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- sshtidy
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/sshtidy` and `brew upgrade`. It runs on Linux and macOS.

## Usage

```sh
sshtidy ~/.ssh
```

```
KEY         TYPE      PASSPHRASE
backup      ed25519   no
id_ed25519  ed25519   yes
  config: web1 web2
id_rsa_old  rsa 1024  no
  weak: RSA under 2048 bits, replace it
spare       ed25519   yes
```

To see what the keys open, fetch the `authorized_keys` file and the log of each server first. sshtidy connects to nothing itself:

```sh
scp deploy@web1:.ssh/authorized_keys deploy@web1.keys
ssh root@web1 journalctl -t sshd -t sshd-session -o short-iso > web1.log
sshtidy ~/.ssh --authorized deploy@web1.keys --log web1=web1.log
```

With the files of two servers:

```
KEY         TYPE      PASSPHRASE  LAST USED                                            OPENS
backup      ed25519   no          2026-12-27, web2.log line 55                         root@web2, limited by command restrict
id_ed25519  ed25519   yes         2026-12-27, web1.log line 120                        deploy@web1
                                  no proof on 55 of 57 days, 2026-11-01 to 2026-12-27  root@web2
  config: web1 web2
id_rsa_old  rsa 1024  no          no proof 2026-09-01 to 2026-12-27                    deploy@web1
  weak: RSA under 2048 bits, replace it
spare       ed25519   yes         no proof on 55 of 57 days, 2026-11-01 to 2026-12-27  nothing seen

KEY NOT HERE                                        TYPE     LAST USED                     OPENS
SHA256:+9w86gxvEGDNAacvJF+DMta+Jhp7rZkTwlxnubC1h2I  ed25519  2026-12-02, web1.log line 94  deploy@web1
  comment: alex@tablet

LOG OF  FROM        TO          DAYS      LOGINS WITH A KEY  OTHER LOGINS
web1    2026-09-01  2026-12-27  118       2                  0
web2    2026-11-01  2026-12-27  55 of 57  1                  0
  no line: 2026-11-20 to 2026-11-21
```

More examples:

```sh
sshtidy ~/.ssh --authorized root@web1=/backup/web1/authorized_keys --log web1=/backup/web1/auth.log.2.gz
ssh root@web1 cat /var/log/auth.log | sshtidy ~/.ssh --log web1=-
sshtidy ~/.ssh --check
sshtidy ~/.ssh --json
```

`sshtidy --help` describes every option, the names before a file and the exit codes, and [docs/json.md](docs/json.md) the JSON. `sshtidy --completions <shell>` prints a completion script and `sshtidy --man` the manual page.

### What the answers mean

- **A date** is the last login with that key, and the line of the log that shows it. A login with a certificate also counts for the key that signed it.
- **no proof** means that no login with the key is in the log. It names the days from the first line to the last, and how many of them have a line at all. It does not mean that the key is unused: logs are thrown away, and a key can have opened something else.
- **unclear** is the same for a log in which something could not be read or understood, or that shows no login of any kind. A message says what, and the exit code is 1. A server without any login changes the exit code only when you gave an account on it.
- **no log** means that no log of that server was given.
- **not in its file** means that the key opened the account once and is not in the `authorized_keys` file that you gave.
- **limited by** and **allows** name the options of the line and of the certificate. A key that is on several lines has a row for each that differs, because sshd tries the next line when one refuses.
- **refused** means that the file has the key and sshd does not take it: the line or the certificate has expired, or has an option that OpenSSH does not know. When only the server can tell, as with a service by name in `permitopen`, it says **unclear** there too.

A server that asks for a second factor often logs only that, and not the key. A server with `LogLevel ERROR` logs no login at all, only the session that PAM opens for it. Without PAM, as on Alpine, such a server leaves no trace of a login. sshtidy then says how many logins to the account name no key, when they are later than the last one with the key. A server can also take keys from another place than `authorized_keys`, and anybody who may write to its log can make up a login.

A log is joined with an account by the name of the server. When the log has only `web1`, and the accounts are on `web1.prod.example` and `web1.dev.example`, sshtidy joins nothing and asks for `--log web1.prod.example=FILE`. Two servers that both call themselves `web1` in their logs look like one: sshtidy says when several files count as one server, and a name for each file keeps them apart. In a log of several servers a line belongs to the server that it names, also behind `--log web1=FILE`.

### What it does with your keys

- It reads the files in the directory that you name, and the files behind `--authorized` and `--log`. Nothing else, also not when the config points to it: that is named instead.
- It takes the public part from a private key and never asks for a passphrase. Nothing of the private part is shown, also not in an error.
- It changes no file, asks no agent, opens no connection and starts no program, also not the one behind `Match exec` in a config.

### What it reads

Private keys of OpenSSH, PEM and PuTTY. Logs of the OpenSSH server in the forms of syslog, BusyBox and `journalctl -o short-iso`, plain or packed by gzip. A log without years gets them from the date of the file. Logs of Dropbear and logins that name their key by MD5, as before OpenSSH 6.8, cannot be compared.

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md). `cargo bench` measures the budgets in [docs/brief.md](docs/brief.md).

## License

[MIT](LICENSE)
