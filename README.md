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
KEY         TYPE      PASSPHRASE  LAST USED                          OPENS
backup      ed25519   no          2026-12-27, web2.log line 13       root@web2, limited by command restrict
id_ed25519  ed25519   yes         2026-12-27, web1.log line 26       deploy@web1
                                  no proof 2026-11-01 to 2026-12-27  root@web2
  config: web1 web2
id_rsa_old  rsa 1024  no          no proof 2026-09-01 to 2026-12-27  deploy@web1
  weak: RSA under 2048 bits, replace it
spare       ed25519   yes         no proof 2026-11-01 to 2026-12-27  nothing seen

KEY NOT HERE                                        TYPE     LAST USED                     OPENS
SHA256:rHYzEDH1p0I3/+3sZjispRl/3+oCtLJsdWMUAi0Zuqs  ed25519  2026-12-02, web1.log line 20  deploy@web1
  comment: alex@tablet

LOG OF  FROM        TO          LOGINS WITH A KEY  OTHER LOGINS
web1    2026-09-01  2026-12-27  2                  0
web2    2026-11-01  2026-12-27  1                  0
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

- **A date** is the last login with that key, and the line of the log that shows it.
- **no proof** means that no login with the key is in the log, which covers the days that are named. It does not mean that the key is unused: logs are thrown away, and a key can have opened something else.
- **no log** means that no log of that server was given.
- **not in its file** means that the key opened the account once and is not in the `authorized_keys` file that you gave.

A server that asks for a second factor often logs only that, and not the key. sshtidy then says how many logins to the account name no key. A server can also take keys from another place than `authorized_keys`, and anybody who may write to its log can make up a login.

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
