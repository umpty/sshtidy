# JSON

`--json` writes one object. Fields can be added in a later version and are never renamed or removed within a major one. A field without a value is `null`. Days are `2026-12-27`, times are `2026-12-27T18:46:41` with the zone behind it when the log has one.

| Field | Holds |
|---|---|
| `version` | The version of this format, 1 |
| `keys` | The keys in the directory |
| `elsewhere` | Keys that open an account or came in, and are not in the directory. The same fields as in `keys` |
| `logs` | What the logs cover, one entry for each server |
| `missing` | Keys that the config names and that are not there. The same fields as in `config` |
| `failures` | What could not be read or compared, as text |
| `notes` | What was left out, as text |

## A key

| Field | Holds |
|---|---|
| `path` | The file under the directory. `null` in `elsewhere` |
| `type` | The name that SSH gives to the kind of key, such as `ssh-ed25519`. `null` when only a log shows the key, or when its format hides it |
| `bits` | The size, for kinds with more than one |
| `fingerprint` | `SHA256:...`, as `ssh-keygen -l` writes it |
| `comment` | The comment behind the public key |
| `private` | Whether the private key is in the directory |
| `passphrase` | Whether the private key has a passphrase |
| `accounts` | The accounts that it opens or opened |
| `certificates` | Its certificates |
| `config` | Where the config names it |
| `findings` | What is weak, or good to know |

## An account

| Field | Holds |
|---|---|
| `user` | The name of the user |
| `host` | The server. In an entry of `logs`, the server of the log |
| `listed` | Whether the `authorized_keys` file of the account has the key. `null` when that file was not given, or when a certificate opened the account |
| `file` | The `authorized_keys` file. In `config` the config |
| `line` | The line in that file. In `last_used` the line in the log |
| `limits` | The options of the line and of the certificate that limit what the key can do, without their values |
| `allows` | What `restrict` took and another option gave back, and `no-touch-required` for a key in hardware |
| `refused` | Why sshd refuses the key although the file has it, such as `expired on 2020-01-01`. `null` when it does not |
| `unclear` | Why only the server can tell whether it takes the line, such as a service by name in `permitopen`. `null` otherwise |
| `by_certificate` | Whether a certificate of the key opens the account |
| `is_authority` | Whether the key opens nothing itself, and signs the certificates that do |
| `last_used` | The last login with the key |
| `no_proof` | The days in which the logs show no login with the key: `first`, `last`, `logged_days` and `certain`. `null` with a login, and without a log |
| `other_logins` | Logins to the account that name no key, before or after the last one with the key: `count` and `last`. In an entry of `logs` only the number |

An account has an entry for each line of its file that has the key, when the lines differ. sshd tries the next one when one refuses. For a key with `is_authority`, `last_used` is the last login with a certificate that it signed.

`no_proof` is also a field of a key without accounts, with the days that all logs share. It is `null` when there are none.

## Smaller parts

| Field | Holds |
|---|---|
| `time` | When the last login was |
| `logins` | How many logins there were. In an entry of `logs`, those that name a key |
| `from` | The address that the login came from |
| `log` | The file that shows it |
| `first` | The first day |
| `last` | The last day |
| `count` | How many |
| `logged_days` | How many of the days from the first to the last have a line |
| `silent` | The days without any line: `first` and `last` of each stretch |
| `certain` | Whether everything that could show a login was read and understood |
| `year_guessed` | Whether the log has no years, so that they were guessed from the date of the file |
| `id` | The name in the certificate |
| `principals` | The accounts or roles that the certificate is for |
| `until` | The last day of the certificate, or of the account for this key |
| `authority` | The fingerprint of the key that signed the certificate |
| `hosts` | The hosts in the config, as written there |
| `key` | The path of the key in the config, as written there |
| `code` | A fixed name for the finding: `dsa`, `short-rsa`, `open-permissions` and `open-list` are weak, `medium-rsa`, `same-key`, `told-by-pub`, `other-pub` and `putty` are good to know |
| `weak` | Whether the finding makes `--check` fail |
| `text` | The finding in words |
