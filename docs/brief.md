# Brief

| Field | Value |
|---|---|
| Size | tool |
| Blueprint | [cli.md](https://github.com/umpty/handbook/blob/main/blueprints/cli.md) |
| Stack | rust |
| Owner | ssl |

## Problem

A directory with SSH keys only grows. Which key still opens something, and what, is spread over the `authorized_keys` files and the logs of every server. So old and weak keys stay, because removing the wrong one locks somebody out.

## Users

People with a handful of keys and servers: administrators, developers, people with a server at home. They can copy a file from a server and know what a fingerprint is.

## Prior art

Run on 2026-12-28 in a container with Debian 13, on made-up keys, a real sshd 10.0 and its log.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| Keyward 1.2.0 (MIT) | Used | Lists the keys with type, size, passphrase and the hosts of the config. Finds short keys, open permissions and certificates that end | Says nothing about accounts or use. Counts every key without a passphrase as critical, and exits 0 all the same unless asked otherwise. `Include` is on its roadmap | Listing passphrase and hosts next to each key |
| ssh-key-audit 1.0.0 of int3erlud3 (MIT) | Used | Reads `authorized_keys` and the log of one server, and shows who came in with which key | Looks from one server, not from the keys that you have. Does not show a key that is listed and was never used. Does not say which days the log covers. Reports a login by a certificate as a key that is not present, while its authority is in the file | The states of a login |
| sshkey-audit of chasebuilds (MIT) | Read | Compares many servers with a list of owners | Nothing about use | Nothing |
| ssh-audit 3.9 (MIT) | Read | The algorithms of a server | Not about the keys of users | Nothing |

## What makes this one worth using

1. It starts from the keys that you have and says for each account that a key opens when it was last used, with the line of the log that proves it.
2. It never calls a key unused. Without a login it names the days that the log covers, the logins that name no key, and the servers of which there is no log. It says "no proof" only when everything in the logs that could show a login was understood.
3. It reads the options of a line as sshd does, and shows which lines and certificates sshd refuses.

## Stack

Rust: one binary for people without a toolchain, that reads untrusted files at speed and starts at once ([stack.md](https://github.com/umpty/handbook/blob/main/stack.md), step 3). Python was ruled out because it needs an interpreter, Go because nothing here is about the network.

The parts of the key formats that are needed are read by code of our own: the crates for it also read the private part, which this program has no use for.

## Scope

- The keys in a directory: kind, size, passphrase, certificates, the hosts in the config that name them.
- The accounts that each key opens, from `authorized_keys` files, also through a certificate.
- The last login for each account, from logs, with the days that they cover.
- Weak keys: DSA, RSA under 2048 bits, and private keys that other users can reach.
- Keys that open an account and are not in the directory, and keys that the config names and that are gone.
- Text, JSON, and an exit code for scripts.

## Non goals

- Connecting to servers, or trying a key.
- Removing, making or changing keys.
- Agents, accounts at GitHub and the like, `known_hosts`, a screen.

## Updates

One command installs and updates it on Linux and macOS, with the umpty installer or Homebrew. Nothing is stored between runs, so there is nothing to migrate.

## Budgets

| Budget | Target | Measured by |
|---|---|---|
| Start, 99th percentile of 200 runs of `--version` | under 50 ms | `benches/budgets.rs` |
| A log of 1 GB, in which the lines of two servers take turns | under 5 s | `benches/budgets.rs` |
| Resident memory for that log | under 50 MB | `benches/budgets.rs` |

## Entry points

| Input | Defended against |
|---|---|
| Arguments | Parsed into types first. A file without a clear owner is refused, because a wrong name would join the wrong log |
| The directory | Links to directories are not followed. Pipes, devices and sockets in it are never opened. At most 10,000 files, 16 levels deep, and 1 MiB of each |
| Private keys | Lengths are checked before use. The private part is stepped over and is in no message. A `.pub` file is believed only when the key itself hides which one it is, and the output says so |
| The config | Read, never run and never handed to ssh. Includes and keys outside of the directory are named and not opened. `~/.ssh` means the directory that was given, so a copy is read as a copy |
| `authorized_keys` | At most 16 MiB. The values of options are not shown, because a command can hold a secret |
| Logs | Read as a stream, 64 KiB of each line and at most 100,000 servers and users. A login counts only when sshd stands where the name of the program belongs, so a user name made by a stranger is no login. With `HOST=` a log of several servers keeps their own names |
| Names in all of these | Control characters, and those that change the direction of text or cannot be seen, are written out in text and in JSON |

Out of scope: somebody who may write to the log of a server can make up a login, and a server can take keys from another source than the file that was given.

## Choices

- **Only the fingerprint joins.** Comments and file names are the same for different keys all the time.
- **The exit code follows what is certain.** A key without a passphrase, or RSA under 3072 bits, is shown and does not fail a check.
- **What was asked for and could not be read or compared fails the run.** That includes a login in a form that is not understood or by a program with another name than that of sshd, a line of `authorized_keys` with something like a key in it, an option that is not known, a name of a server that fits several, a log without any login of a server with a given account, and years that had to be guessed in a log whose days jump.
- **Every day without a line is told.** A quiet server has many, and a day of which the log was lost looks the same.
- **A line is called refused only when sshd surely refuses it.** What depends on the server, such as a service by name, is unclear. The rules are those of the source of OpenSSH, and the test with real servers holds them against sshd.
- **A session that PAM opens without a login before it counts as a login without a key.** The two belong together by the number of the process.
- **A doubt is about one server** when the line tells which.
- **The clock decides what has expired.** A time without a zone in `authorized_keys` counts as expired once it is past in every zone.
- **A certificate for no name counts as one that opens.** Servers before OpenSSH 10.3 accept it, and a key that is wrongly shown as useful costs less than the reverse.

## Deviations

- **No Windows build**, and **no `--quiet`**. The reasons are in [CONTRIBUTING.md](../CONTRIBUTING.md#deviations).

## Done

- Kind, size, fingerprint and passphrase agree with `ssh-keygen` for every kind and format it makes, on Linux and macOS.
- With real servers of several systems, every login is found and no other key gets one, and sshd lets in exactly the keys that are shown as such, over 50 lines and certificates that are right, wrong and expired. One of them only the server can judge.
- A log that starts yesterday, a second factor and a missing log each show that they prove nothing.
- No output holds a part of a private key, also for files that are cut off or damaged.
- Every option, exit code and message was tried by hand.
