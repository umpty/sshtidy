# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- Rust through [rustup](https://rustup.rs); the toolchain is pinned in `rust-toolchain.toml`
- make
- `make setup` installs the remaining tools
- `ssh-keygen` for the tests, which make every key they use
- Docker for `make real`, which logs in to real servers in containers and compares what sshtidy says about it

## Deviations

- There is no Windows build. Who can reach a private key is decided there by access lists, which this program does not read, and an answer about that would be a guess.
- There is no `--quiet`. Everything on stderr names something that was not read or not looked at, and hiding that would make the answer wrong.
