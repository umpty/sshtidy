//! Reads which hosts in the config of the ssh client name which key. The config
//! can start programs through `Match exec`, so it is only read, never handed to
//! ssh.

use std::collections::BTreeSet;
use std::io;
use std::path::{Component, Path, PathBuf};

use glob::{MatchOptions, Pattern};

/// ssh goes no deeper either.
const DEEPEST_INCLUDE: usize = 16;
const MOST_INCLUDES: usize = 1_000;
const LIKE_THE_SHELL: MatchOptions = MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: true,
};

/// A key that the config names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The hosts as they are written, or what stands for them.
    pub hosts: String,
    pub key: Target,
    /// As it is written.
    pub written: String,
    pub file: PathBuf,
    pub line: u64,
}

/// What a path in the config points to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Under the directory that was given.
    Inside(PathBuf),
    /// Elsewhere, where this program does not look.
    Outside,
    /// It differs for each connection.
    Varies,
}

#[derive(Debug, Default)]
pub struct Config {
    pub named: Vec<Named>,
    /// Files that an `Include` names and that lie elsewhere, as written.
    pub outside: Vec<String>,
    pub unreadable: Vec<(PathBuf, io::Error)>,
    /// Set when the includes go too deep or in a circle.
    pub is_too_deep: bool,
}

/// Reads `config` in a directory, which has a few names: as it was given and
/// without links. `files` are the ones that can be included, by their path under
/// the directory, and `load` reads one of them.
pub fn read(
    roots: &[PathBuf],
    files: &BTreeSet<PathBuf>,
    load: &dyn Fn(&Path) -> io::Result<Vec<u8>>,
) -> Config {
    let mut reading = Reading {
        roots,
        files,
        load,
        config: Config::default(),
        hosts: "all hosts".to_owned(),
        includes: 0,
    };
    reading.file(Path::new("config"), 0);
    reading.config
}

struct Reading<'a> {
    roots: &'a [PathBuf],
    files: &'a BTreeSet<PathBuf>,
    load: &'a dyn Fn(&Path) -> io::Result<Vec<u8>>,
    config: Config,
    hosts: String,
    includes: usize,
}

impl Reading<'_> {
    fn file(&mut self, path: &Path, depth: usize) {
        if !self.files.contains(path) {
            return;
        }
        self.includes += 1;
        if depth > DEEPEST_INCLUDE || self.includes > MOST_INCLUDES {
            self.config.is_too_deep = true;
            return;
        }
        let content = match (self.load)(path) {
            Ok(content) => content,
            Err(error) => {
                self.config.unreadable.push((path.to_owned(), error));
                return;
            }
        };
        for (number, line) in (1..).zip(content.split(|byte| *byte == b'\n')) {
            let line = String::from_utf8_lossy(line);
            let mut words = words(&line);
            if words.len() < 2 {
                continue;
            }
            let values = words.split_off(1);
            match words[0].to_ascii_lowercase().as_str() {
                "host" => self.hosts = values.join(" "),
                "match" => self.hosts = matched(&values, number),
                "identityfile" => self.named(&values[0], path, number),
                "include" => {
                    let outer = self.hosts.clone();
                    for value in &values {
                        self.include(value, depth);
                        self.hosts.clone_from(&outer);
                    }
                }
                _ => {}
            }
        }
    }

    fn named(&mut self, written: &str, file: &Path, line: u64) {
        if written.eq_ignore_ascii_case("none") {
            return;
        }
        self.config.named.push(Named {
            hosts: self.hosts.clone(),
            key: self.target(written),
            written: written.to_owned(),
            file: file.to_owned(),
            line,
        });
    }

    fn include(&mut self, written: &str, depth: usize) {
        let is_relative = !written.starts_with(['~', '/']);
        let target = if is_relative {
            inside(Path::new(written))
        } else {
            self.target(written)
        };
        let Target::Inside(path) = target else {
            self.config.outside.push(written.to_owned());
            return;
        };
        let Ok(pattern) = Pattern::new(&path.to_string_lossy()) else {
            self.config.outside.push(written.to_owned());
            return;
        };
        let files = self.files;
        for file in files {
            if self.config.is_too_deep {
                return;
            }
            if pattern.matches_path_with(file, LIKE_THE_SHELL) {
                self.file(file, depth + 1);
            }
        }
    }

    /// Resolves a path. `~/.ssh` is the directory that was given, so that a copy
    /// of a directory is read as a copy and not as the one of this user.
    fn target(&self, written: &str) -> Target {
        let mut path = String::new();
        let mut rest = written;
        while let Some(at) = rest.find(['%', '$']) {
            path.push_str(&rest[..at]);
            let token = &rest[at..];
            if token.starts_with("%%") {
                path.push('%');
            } else if token.starts_with("%d") {
                path.push('~');
            } else if token.starts_with('%') || token.starts_with("${") {
                return Target::Varies;
            } else {
                path.push('$');
                rest = &token[1..];
                continue;
            }
            rest = &token[2..];
        }
        path.push_str(rest);
        if let Some(home) = path.strip_prefix("~/") {
            return match Path::new(home).strip_prefix(".ssh") {
                Ok(path) => inside(path),
                Err(_) => Target::Outside,
            };
        }
        let path = Path::new(&path);
        let under = self
            .roots
            .iter()
            .find_map(|root| path.strip_prefix(root).ok());
        under.map_or(Target::Outside, inside)
    }
}

/// A path that does not leave its directory through `..`.
fn inside(path: &Path) -> Target {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => clean.push(name),
            Component::CurDir => {}
            Component::ParentDir if clean.pop() => {}
            _ => return Target::Outside,
        }
    }
    Target::Inside(clean)
}

/// The hosts of a `Match`, when it names them. The rest of the line can hold a
/// command, which is not repeated.
fn matched(criteria: &[String], line: u64) -> String {
    match criteria {
        [all] if all.eq_ignore_ascii_case("all") => "all hosts".to_owned(),
        [key, hosts] if key.eq_ignore_ascii_case("host") => hosts.replace(',', " "),
        _ => format!("Match in line {line}"),
    }
}

/// Splits a line as ssh does: `key value`, `key=value`, quotes and `#`.
fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut rest = line.trim();
    while !rest.is_empty() && !rest.starts_with('#') {
        let is_key = words.is_empty();
        let (word, after) = if let Some(quoted) = rest.strip_prefix('"') {
            let Some((word, after)) = quoted.split_once('"') else {
                return Vec::new();
            };
            (word, after)
        } else {
            let end = rest.find(|c: char| c.is_whitespace() || (is_key && c == '='));
            rest.split_at(end.unwrap_or(rest.len()))
        };
        words.push(word.to_owned());
        rest = after.trim_start();
        if is_key {
            rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
        }
    }
    words
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn config(files: &[(&str, &str)]) -> Config {
        let load = |path: &Path| {
            let file = files.iter().find(|(name, _)| Path::new(name) == path);
            file.map(|(_, content)| content.as_bytes().to_vec())
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        };
        let names = files.iter().map(|(path, _)| PathBuf::from(path)).collect();
        read(&["/home/me/.ssh".into()], &names, &load)
    }

    fn named(files: &[(&str, &str)]) -> Vec<(String, Target)> {
        let named = config(files).named;
        named
            .into_iter()
            .map(|named| (named.hosts, named.key))
            .collect()
    }

    fn at(hosts: &str, path: &str) -> (String, Target) {
        (hosts.to_owned(), Target::Inside(path.into()))
    }

    #[test]
    fn reads_every_way_to_write_a_line() {
        let text = "IdentityFile ~/.ssh/all\nHost web1 web2 # both\n\tidentityfile=/home/me/.ssh/a\n\
            HOST = db\n IdentityFile \"%d/.ssh/two words\"\nMatch host x,y\nIdentityFile ~/.ssh/./k/../b\n\
            Match all\nIdentityFile none\nIdentityFile \"open\nIdentityFile\n#IdentityFile ~/.ssh/no\n";
        assert_eq!(
            named(&[("config", text)]),
            [
                at("all hosts", "all"),
                at("web1 web2", "a"),
                at("db", "two words"),
                at("x y", "b")
            ]
        );
    }

    #[test]
    fn knows_what_lies_elsewhere_or_varies() {
        for (path, expected) in [
            ("~/keys/a", Target::Outside),
            ("/etc/key", Target::Outside),
            ("~/.ssh/../../x", Target::Outside),
            ("key", Target::Outside),
            ("~other/key", Target::Outside),
            ("~/.ssh/%h", Target::Varies),
            ("${KEYS}/a", Target::Varies),
            ("~/.ssh/100%%$", Target::Inside("100%$".into())),
        ] {
            let text = format!("IdentityFile {path}");
            assert_eq!(
                named(&[("config", &text)]),
                [("all hosts".to_owned(), expected)]
            );
        }
    }

    #[test]
    fn a_command_is_not_repeated() {
        let text = "Match host x exec \"touch marker\"\nIdentityFile ~/.ssh/a";
        assert_eq!(named(&[("config", text)]), [at("Match in line 1", "a")]);
    }

    #[test]
    fn includes_stay_in_their_block() {
        let files = [
            (
                "config",
                "Host web1\nInclude conf.d/* ~/.ssh/more\nIdentityFile ~/.ssh/c\nInclude /etc/x",
            ),
            ("conf.d/.hidden", "IdentityFile ~/.ssh/no"),
            (
                "conf.d/one",
                "IdentityFile ~/.ssh/a\nHost web2\nIdentityFile ~/.ssh/b",
            ),
            ("conf.d/deep/two", "IdentityFile ~/.ssh/no"),
            ("more", "IdentityFile ~/.ssh/m"),
        ];
        let expected = [
            at("web1", "a"),
            at("web2", "b"),
            at("web1", "m"),
            at("web1", "c"),
        ];
        assert_eq!(named(&files), expected);
        assert_eq!(config(&files).outside, ["/etc/x"]);
    }

    #[test]
    fn a_circle_of_includes_ends() {
        assert!(config(&[("config", "Include *\nInclude *"), ("b", "Include *")]).is_too_deep);
    }

    proptest! {
        #[test]
        fn any_text_is_read_without_a_crash(text: String, path: String) {
            _ = named(&[("config", &text)]);
            _ = named(&[("config", &format!("IdentityFile {path}\nInclude {path}"))]);
        }
    }
}
