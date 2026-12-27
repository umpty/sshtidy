<img src=".github/logo.svg" width="72" height="72" alt="">

# sshtidy

Shows which SSH keys still open an account, which show no sign of use and which are weak.

Not released yet.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- sshtidy
```

Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/umpty/install/main/install.ps1))) -Name sshtidy
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/sshtidy` and `brew upgrade`.

## Usage

```sh
sshtidy
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
