//! Finds the keys in a directory such as `~/.ssh`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::acl;
use crate::config::{self, Config};
use crate::input;
use crate::private::{self, Format};
use crate::public::{Certificate, Parsed, PublicKey, parse_line};
use crate::text::{self, count};

/// No key comes near this size.
const LARGEST_KEY: u64 = 1 << 20;
const LARGEST_CONFIG: u64 = 16 << 20;
const MOST_FILES: usize = 10_000;
const DEEPEST: usize = 16;

/// Something that the reader has to know about what was looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remark {
    /// Whether something that was asked for could not be done.
    pub is_failure: bool,
    pub text: String,
}

impl Remark {
    pub fn failure(text: String) -> Self {
        Self {
            is_failure: true,
            text,
        }
    }

    pub fn note(text: String) -> Self {
        Self {
            is_failure: false,
            text,
        }
    }

    pub fn unread(path: &Path, error: &io::Error) -> Self {
        Self::failure(format!(
            "cannot read {}: {}",
            text::path(path),
            reason(error)
        ))
    }
}

/// What the system says, without its number.
pub fn reason(error: &io::Error) -> String {
    let text = error.to_string();
    match text.find(" (os error ") {
        Some(end) => text[..end].to_owned(),
        None => text,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    Private {
        has_passphrase: bool,
        format: Format,
        mode: u32,
        /// Whether an access control list lets others in.
        is_open_by_list: bool,
    },
    PublicOnly,
}

#[derive(Debug)]
pub struct LocalKey {
    /// Under the directory.
    pub path: PathBuf,
    pub holds: Holds,
    /// `None` when neither the key nor a `.pub` file tells.
    pub key: Option<PublicKey>,
    /// Set when only the `.pub` file next to it tells which key it is.
    pub is_told_by_pub: bool,
    /// Set when the `.pub` file next to it belongs to another key.
    pub has_other_pub: bool,
    pub comment: String,
    pub certificates: Vec<Certificate>,
}

#[derive(Debug, Default)]
pub struct Directory {
    pub keys: Vec<LocalKey>,
    pub files: BTreeSet<PathBuf>,
    pub config: Config,
    pub remarks: Vec<Remark>,
}

/// Who can reach a file.
struct Access {
    mode: u32,
    is_open_by_list: bool,
}

#[derive(Default)]
struct Found {
    files: BTreeSet<PathBuf>,
    private: Vec<(PathBuf, private::Private, Access)>,
    public: BTreeMap<PathBuf, (Parsed, String)>,
    remarks: Vec<Remark>,
}

/// Reads the directory. Only a directory that cannot be listed is an error.
pub fn read(root: &Path) -> io::Result<Directory> {
    let mut found = Found::default();
    let entries = fs::read_dir(root)?;
    found.walk(root, Path::new(""), entries, 0);
    let mut roots = vec![std::path::absolute(root)?];
    roots.extend(root.canonicalize());
    let load = |path: &Path| input::read(&root.join(path), LARGEST_CONFIG);
    let config = config::read(&roots, &found.files, &load);
    Ok(found.pair(root, config))
}

impl Found {
    fn walk(&mut self, root: &Path, under: &Path, entries: fs::ReadDir, depth: usize) {
        for entry in entries {
            if self.files.len() >= MOST_FILES {
                return;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    self.remarks.push(Remark::unread(&root.join(under), &error));
                    continue;
                }
            };
            let path = under.join(entry.file_name());
            let full = root.join(&path);
            let metadata = match full.metadata() {
                Ok(metadata) => metadata,
                Err(error) => {
                    self.remarks.push(Remark::unread(&full, &error));
                    continue;
                }
            };
            if metadata.is_file() {
                self.file(&full, &path, &metadata);
                self.files.insert(path);
                if self.files.len() == MOST_FILES {
                    let many = count(MOST_FILES as u64, "file");
                    let text = format!("stopped in {} after {many}", text::path(root));
                    self.remarks.push(Remark::failure(text));
                }
            } else if metadata.is_dir() {
                self.enter(root, &path, &entry, depth + 1);
            }
        }
    }

    fn enter(&mut self, root: &Path, path: &Path, entry: &fs::DirEntry, depth: usize) {
        let full = root.join(path);
        let is_link = entry.file_type().is_ok_and(|kind| kind.is_symlink());
        if is_link || depth > DEEPEST {
            let why = if is_link {
                "it is a link to a directory"
            } else {
                "it is too deep"
            };
            let text = format!("did not look in {}: {why}", text::path(&full));
            self.remarks.push(Remark::note(text));
            return;
        }
        match fs::read_dir(&full) {
            Ok(entries) => self.walk(root, path, entries, depth),
            Err(error) => self.remarks.push(Remark::unread(&full, &error)),
        }
    }

    fn file(&mut self, full: &Path, path: &Path, metadata: &fs::Metadata) {
        use std::io::Read;
        let mut content = Vec::new();
        let read = input::open(full).and_then(|file| {
            (&file).take(LARGEST_KEY).read_to_end(&mut content)?;
            Ok(file)
        });
        let file = match read {
            Ok(file) => file,
            Err(error) => {
                self.remarks.push(Remark::unread(full, &error));
                return;
            }
        };
        match private::parse(&content) {
            Some(Ok(key)) => {
                let is_open_by_list = acl::is_open(&file, metadata.uid());
                if let Err(error) = &is_open_by_list {
                    let (path, reason) = (text::path(full), reason(error));
                    let text = format!("cannot tell who can reach {path}: {reason}");
                    self.remarks.push(Remark::failure(text));
                }
                let access = Access {
                    mode: metadata.permissions().mode() & 0o777,
                    is_open_by_list: is_open_by_list.unwrap_or(false),
                };
                self.private.push((path.to_owned(), key, access));
                return;
            }
            Some(Err(wrong)) => {
                let text = format!("cannot use {}: {}", text::path(full), wrong.reason());
                self.remarks.push(Remark::failure(text));
                return;
            }
            None => {}
        }
        if path.extension().is_some_and(|extension| extension == "pub") {
            if let Some(public) = content.split(|byte| *byte == b'\n').find_map(parse_line) {
                self.public.insert(path.to_owned(), public);
            } else {
                let text = format!("found no public key in {}", text::path(full));
                self.remarks.push(Remark::failure(text));
            }
        }
    }

    /// Puts the files together that belong to one key.
    fn pair(mut self, root: &Path, config: Config) -> Directory {
        let mut keys = Vec::new();
        for (path, private, access) in self.private {
            let public = self.public.get(&beside(&path));
            let public = public.filter(|(public, _)| public.certificate.is_none());
            let told = public.map(|(public, _)| &public.key);
            let own = private.key.map(|parsed| parsed.key);
            if own.is_none() && told.is_none() {
                let text = format!(
                    "cannot tell which key {} is: its format hides that, and there is no .pub file",
                    text::path(&root.join(&path))
                );
                self.remarks.push(Remark::failure(text));
            }
            let has_other_pub = own.is_some() && told.is_some() && own.as_ref() != told;
            let comment = public
                .filter(|_| !has_other_pub)
                .map(|(_, comment)| comment.clone());
            keys.push(LocalKey {
                holds: Holds::Private {
                    has_passphrase: private.has_passphrase,
                    format: private.format,
                    mode: access.mode,
                    is_open_by_list: access.is_open_by_list,
                },
                is_told_by_pub: own.is_none() && told.is_some(),
                has_other_pub,
                key: own.or_else(|| told.cloned()),
                comment: comment.or(private.comment).unwrap_or_default(),
                certificates: Vec::new(),
                path,
            });
        }
        let (certified, plain): (Vec<_>, Vec<_>) = self
            .public
            .into_iter()
            .partition(|(_, (parsed, _))| parsed.certificate.is_some());
        for (path, (parsed, comment)) in plain.into_iter().chain(certified) {
            let same = |key: &&mut LocalKey| key.key.as_ref() == Some(&parsed.key);
            let mut is_known = false;
            for key in keys.iter_mut().filter_map(|key| Some(key).filter(same)) {
                is_known = true;
                key.certificates.extend(parsed.certificate.clone());
            }
            if !is_known {
                keys.push(LocalKey {
                    path,
                    holds: Holds::PublicOnly,
                    key: Some(parsed.key),
                    is_told_by_pub: false,
                    has_other_pub: false,
                    comment,
                    certificates: parsed.certificate.into_iter().collect(),
                });
            }
        }
        keys.sort_by(|one, other| one.path.cmp(&other.path));
        Directory {
            keys,
            files: self.files,
            config,
            remarks: self.remarks,
        }
    }
}

/// The name of the `.pub` file of a key.
pub fn beside(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".pub");
    name.into()
}
