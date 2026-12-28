//! Brings keys, accounts and logs together. The only thing that joins them is
//! the fingerprint: names and comments prove nothing.

use std::collections::BTreeSet;
use std::path::PathBuf;

use jiff::Timestamp;
use jiff::civil::Date;
use serde::Serialize;

use crate::access::{Listed, Used, Way};
use crate::authorized::Authorized;
use crate::config::Target;
use crate::directory::{Directory, Holds, LocalKey, Remark, beside};
use crate::hosts;
use crate::log::{Last, Server};
use crate::private::Format;
use crate::public::{Certificate, Fingerprint, PublicKey};
use crate::text;
use crate::time::{gaps, utc_day};

const SHORTEST_RSA: u32 = 2048;
const GOOD_RSA: u32 = 3072;
const FOR_OTHERS: u32 = 0o077;

/// An `authorized_keys` file and the account that it belongs to.
#[derive(Debug)]
pub struct Account {
    pub user: String,
    pub host: String,
    pub file: PathBuf,
    pub authorized: Authorized,
}

/// What one log says about one server.
#[derive(Debug)]
pub struct Logged {
    pub file: PathBuf,
    pub server: Server,
    pub is_year_guessed: bool,
    /// Whether the file has something that could be a login of this server and
    /// is not understood.
    pub is_unclear: bool,
    /// Whether the name of the server was given.
    pub is_named: bool,
}

/// The logs, and those that could not be read.
#[derive(Debug, Default)]
pub struct Logs {
    pub read: Vec<Logged>,
    /// The server of each, when it was given. Also a server that could have more
    /// lines, under another name.
    pub unread: Vec<Option<String>>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub version: u8,
    pub keys: Vec<Key>,
    /// Keys that open an account and are not in the directory.
    pub elsewhere: Vec<Key>,
    pub logs: Vec<Coverage>,
    /// Keys that the config names and that are not there.
    pub missing: Vec<Named>,
    /// What could not be read or compared.
    pub failures: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Key {
    pub path: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub bits: Option<u32>,
    #[serde(skip)]
    pub title: String,
    pub fingerprint: Option<String>,
    pub comment: String,
    /// Whether the private key is in the directory.
    pub private: bool,
    pub passphrase: Option<bool>,
    pub accounts: Vec<Access>,
    /// The days that every log covers, for a key without a login.
    pub no_proof: Option<Silence>,
    pub certificates: Vec<Signed>,
    pub config: Vec<Named>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Access {
    pub user: String,
    pub host: String,
    /// Whether the `authorized_keys` file of the account has the key. `None`
    /// when no such file was given.
    pub listed: Option<bool>,
    pub file: Option<String>,
    pub line: Option<u64>,
    pub limits: Vec<&'static str>,
    /// What a line that restricts the key gives back.
    pub allows: Vec<&'static str>,
    pub until: Option<String>,
    /// Why sshd refuses the key, although the file has it.
    pub refused: Option<String>,
    /// What only the server can tell, so that it may refuse the key.
    pub unclear: Option<String>,
    /// Whether it is a certificate that opens the account.
    pub by_certificate: bool,
    /// Whether the key signs the certificates that open the account.
    pub is_authority: bool,
    pub last_used: Option<Proof>,
    /// The days in which no login was found.
    pub no_proof: Option<Silence>,
    /// Logins to this account that name no key, such as those with a password.
    pub other_logins: Option<OtherLogins>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Proof {
    pub time: String,
    pub logins: u64,
    pub from: String,
    pub log: String,
    pub line: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OtherLogins {
    pub count: u64,
    pub last: String,
    /// Whether the last one came after the last login with the key.
    #[serde(skip)]
    pub is_later: bool,
}

/// The days in which the logs show no login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Silence {
    #[serde(flatten)]
    pub days: Days,
    /// The days in between of which the log has a line.
    pub logged_days: usize,
    /// Whether everything that could show a login was read and understood.
    pub certain: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Days {
    pub first: Date,
    pub last: Date,
}

impl Days {
    fn of(days: &BTreeSet<Date>) -> Option<Self> {
        Some(Self {
            first: *days.first()?,
            last: *days.last()?,
        })
    }

    pub fn count(self) -> usize {
        let after = (self.last - self.first).get_days();
        usize::try_from(after).unwrap_or(0) + 1
    }
}

#[derive(Debug, Serialize)]
pub struct Coverage {
    pub host: String,
    #[serde(flatten)]
    pub days: Days,
    /// Logins that name their key.
    pub logins: u64,
    pub other_logins: u64,
    pub logged_days: usize,
    /// The days without any line.
    pub silent: Vec<Days>,
    /// Whether the log has no years, and the date of the file gave them.
    pub year_guessed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Named {
    pub hosts: String,
    pub key: String,
    pub file: String,
    pub line: u64,
}

#[derive(Debug, Serialize)]
pub struct Signed {
    pub id: String,
    pub principals: Vec<String>,
    pub until: Option<String>,
    pub authority: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub code: &'static str,
    /// Whether it makes the key weak, or is only good to know.
    pub weak: bool,
    pub text: String,
}

impl Finding {
    fn weak(code: &'static str, text: impl Into<String>) -> Self {
        Self {
            code,
            weak: true,
            text: text.into(),
        }
    }

    fn note(code: &'static str, text: impl Into<String>) -> Self {
        Self {
            code,
            weak: false,
            text: text.into(),
        }
    }
}

impl Report {
    pub fn is_weak(&self) -> bool {
        let mut keys = self.keys.iter().chain(&self.elsewhere);
        keys.any(|key| key.findings.iter().any(|finding| finding.weak))
    }
}

/// Joins everything.
pub fn audit(
    directory: Directory,
    accounts: &[Account],
    mut logs: Logs,
    now: Timestamp,
    mut remarks: Vec<Remark>,
) -> Report {
    remarks.extend(hosts::join(accounts, &mut logs));
    let evidence = Evidence {
        accounts,
        logs: &logs.read,
        unread: &logs.unread,
        now,
    };
    let (missing, mut unseen) = missing(&directory);
    let mut keys: Vec<Key> = Vec::new();
    for local in &directory.keys {
        let mut key = evidence.local(local);
        key.config = named(&directory, local);
        if let Some(twin) = keys.iter().find(|other| same_key(other, &key)) {
            let path = twin.path.as_deref().unwrap_or_default();
            let text = format!("the same key as {}", text::name(path));
            key.findings.push(Finding::note("same-key", text));
        }
        keys.push(key);
    }
    let known: BTreeSet<Fingerprint> = directory
        .keys
        .iter()
        .filter_map(|local| Some(local.key.as_ref()?.fingerprint))
        .collect();
    let elsewhere = evidence.elsewhere(&known);
    unseen.extend(evidence.without_log());
    let logs = evidence.coverage();
    for log in &logs {
        if log.logins + log.other_logins == 0 {
            let host = text::name(&log.host);
            let text =
                format!("the log of {host} has no login of any kind, so it may not record them");
            // A central log has many servers that nobody asked about.
            let is_asked = accounts.iter().any(|account| account.host == log.host);
            unseen.push(if is_asked {
                Remark::failure(text)
            } else {
                Remark::note(text)
            });
        }
    }
    for certificate in directory.keys.iter().flat_map(|key| &key.certificates) {
        if certificate
            .options
            .refused
            .as_ref()
            .is_some_and(|refusal| refusal.is_unknown)
        {
            let id = text::name(&certificate.id);
            let text = format!("cannot read every option of the certificate {id}");
            remarks.push(Remark::failure(text));
        }
    }
    remarks.splice(0..0, directory.remarks);
    remarks.extend(unseen);
    let (failures, notes): (Vec<_>, Vec<_>) =
        remarks.into_iter().partition(|remark| remark.is_failure);
    let texts = |remarks: Vec<Remark>| remarks.into_iter().map(|remark| remark.text).collect();
    Report {
        version: 1,
        keys,
        elsewhere,
        logs,
        missing,
        failures: texts(failures),
        notes: texts(notes),
    }
}

fn same_key(one: &Key, other: &Key) -> bool {
    one.fingerprint.is_some() && one.fingerprint == other.fingerprint
}

struct Evidence<'a> {
    accounts: &'a [Account],
    logs: &'a [Logged],
    unread: &'a [Option<String>],
    now: Timestamp,
}

impl Evidence<'_> {
    fn local(&self, local: &LocalKey) -> Key {
        let mut findings = Vec::new();
        let mut passphrase = None;
        if let Holds::Private {
            has_passphrase,
            format,
            mode,
            is_open_by_list,
        } = local.holds
        {
            passphrase = Some(has_passphrase);
            if mode & FOR_OTHERS != 0 {
                let text = format!("other users can reach it, its mode is {mode:o} and not 600");
                findings.push(Finding::weak("open-permissions", text));
            }
            if is_open_by_list {
                let text = "other users can reach it through its access control list";
                findings.push(Finding::weak("open-list", text));
            }
            if format == Format::Putty {
                findings.push(Finding::note("putty", "only PuTTY reads this format"));
            }
        }
        if local.is_told_by_pub {
            let text = "its format hides which key it is, so the .pub file was believed";
            findings.push(Finding::note("told-by-pub", text));
        }
        if local.has_other_pub {
            let text = "the .pub file next to it belongs to another key";
            findings.push(Finding::note("other-pub", text));
        }
        let mut key = Key {
            path: Some(raw(&local.path)),
            title: "unknown".to_owned(),
            comment: local.comment.clone(),
            private: matches!(local.holds, Holds::Private { .. }),
            passphrase,
            certificates: local.certificates.iter().map(signed).collect(),
            findings,
            ..Key::default()
        };
        if let Some(public) = &local.key {
            self.describe(&mut key, public, &local.certificates);
        }
        key
    }

    fn describe(&self, key: &mut Key, public: &PublicKey, certificates: &[Certificate]) {
        key.kind = Some(public.kind.clone());
        key.bits = public.bits;
        key.title = public.title();
        key.fingerprint = Some(public.fingerprint.to_string());
        key.findings.extend(strength(public));
        key.accounts = self.accesses(public, certificates);
        if key.accounts.is_empty() {
            key.no_proof = self.covered_by_all();
        }
    }

    fn elsewhere(&self, known: &BTreeSet<Fingerprint>) -> Vec<Key> {
        let mut seen = known.clone();
        let mut keys = Vec::new();
        for entry in self
            .accounts
            .iter()
            .flat_map(|account| &account.authorized.entries)
        {
            if seen.insert(entry.key.fingerprint) {
                let mut key = Key {
                    comment: entry.comment.clone(),
                    ..Key::default()
                };
                self.describe(&mut key, &entry.key, &[]);
                keys.push(key);
            }
        }
        for last in self.logs.iter().flat_map(|log| sorted(&log.server.logins)) {
            let login = &last.login;
            let signer = login.authority.map(|key| (key, &login.authority_title));
            for (fingerprint, title) in [(login.key, &login.title)].into_iter().chain(signer) {
                if seen.insert(fingerprint) {
                    keys.push(Key {
                        title: title.clone(),
                        fingerprint: Some(fingerprint.to_string()),
                        accounts: self.accesses_by_log(fingerprint, &self.logins(fingerprint)),
                        ..Key::default()
                    });
                }
            }
        }
        keys
    }

    /// The accounts that a key opens or opened, by the files and by the logs.
    fn accesses(&self, key: &PublicKey, certificates: &[Certificate]) -> Vec<Access> {
        let mut logins = self.logins(key.fingerprint);
        let mut accesses: Vec<Access> = Vec::new();
        let mut proven = BTreeSet::new();
        for account in self.accounts {
            let mut rows: Vec<Access> = Vec::new();
            for entry in &account.authorized.entries {
                let listed = Listed {
                    account,
                    entry,
                    key,
                    now: self.now,
                };
                for (way, access) in listed.ways(certificates, &logins) {
                    let same =
                        |login: &(usize, &Used)| login.1.way == way && login.1.is_to(account);
                    let used: Vec<_> = logins.iter().enumerate().filter(same).collect();
                    proven.extend(used.iter().map(|(index, _)| *index));
                    let proof = Used::last(used.into_iter().map(|(_, login)| login));
                    let access = self.with_proof(access, proof.as_ref());
                    if !rows.iter().any(|row| row.is_same_as(&access)) {
                        rows.push(access);
                    }
                }
            }
            accesses.extend(rows);
        }
        let mut index = 0;
        logins.retain(|_| {
            index += 1;
            !proven.contains(&(index - 1))
        });
        accesses.extend(self.accesses_by_log(key.fingerprint, &logins));
        accesses
    }

    /// The accounts that only a log shows.
    fn accesses_by_log(&self, key: Fingerprint, logins: &[Used]) -> Vec<Access> {
        let mut accesses: Vec<Access> = Vec::new();
        for login in logins {
            let is_authority = login.way == Way::Signs;
            let is_there = |access: &Access| {
                is_authority
                    && access.is_authority
                    && (&access.user, &access.host) == (&login.user, &login.host)
            };
            if accesses.iter().any(is_there) {
                continue;
            }
            let same = logins.iter().filter(|other| {
                (other.way, &other.user, &other.host) == (login.way, &login.user, &login.host)
            });
            let has_file = self.accounts.iter().any(|account| login.is_to(account));
            let access = Access {
                listed: (has_file && login.way == Way::Key).then_some(false),
                by_certificate: matches!(login.way, Way::Certificate(signer) if signer != key),
                is_authority,
                ..Access::new(login.user.clone(), login.host.clone())
            };
            accesses.push(self.with_proof(access, Used::last(same).as_ref()));
        }
        accesses
    }

    fn with_proof(&self, access: Access, login: Option<&Used>) -> Access {
        Access {
            no_proof: match login {
                Some(_) => None,
                None => self.silence(&access.host),
            },
            other_logins: self.others(&access.user, &access.host, login),
            last_used: login.map(|login| login.proof.clone()),
            ..access
        }
    }

    /// The last login with a key to each account, by each way to use it.
    fn logins(&self, key: Fingerprint) -> Vec<Used> {
        let mut logins: Vec<Used> = Vec::new();
        for log in self.logs {
            for last in sorted(&log.server.logins) {
                let login = &last.login;
                let as_key = (login.key == key).then_some(match login.authority {
                    Some(signer) => Way::Certificate(signer),
                    None => Way::Key,
                });
                let as_authority = (login.authority == Some(key)).then_some(Way::Signs);
                for way in as_key.into_iter().chain(as_authority) {
                    let used = Used {
                        user: login.user.clone(),
                        host: log.server.name.clone(),
                        way,
                        at: last.at.universal(),
                        proof: Proof {
                            time: last.at.to_string(),
                            logins: last.count,
                            from: login.from.clone(),
                            log: raw(&log.file),
                            line: last.line,
                        },
                    };
                    let known = logins.iter_mut().find(|other| {
                        (&other.user, &other.host, other.way) == (&used.user, &used.host, way)
                    });
                    match known {
                        Some(other) => {
                            let both = Used::last([&*other, &used].into_iter());
                            *other = both.unwrap_or(used);
                        }
                        None => logins.push(used),
                    }
                }
            }
        }
        logins
    }

    fn others(&self, user: &str, host: &str, login: Option<&Used>) -> Option<OtherLogins> {
        let logs = self.logs.iter().filter(|log| log.server.name == host);
        let others = logs.filter_map(|log| log.server.others.get(user));
        let (mut count, mut last) = (0, None);
        for other in others {
            count += other.count;
            last = last.max(Some(other.at.universal()));
        }
        last.map(|last| OtherLogins {
            count,
            last: last.date().to_string(),
            is_later: login.is_none_or(|login| login.at <= last),
        })
    }

    /// The days of the logs of one server. A log without sshd tells nothing.
    fn days(&self, host: &str) -> BTreeSet<Date> {
        let logs = self.logs.iter().filter(|log| log.server.name == host);
        let logs: Vec<_> = logs.collect();
        if !logs.iter().any(|log| log.server.has_sshd) {
            return BTreeSet::new();
        }
        logs.iter()
            .flat_map(|log| &log.server.days)
            .copied()
            .collect()
    }

    /// Whether everything about the logins to a server was understood.
    fn is_certain(&self, host: &str) -> bool {
        let is_unread = |unread: &Option<String>| unread.as_ref().is_none_or(|name| name == host);
        let mut logs = self.logs.iter().filter(|log| log.server.name == host);
        !self.unread.iter().any(is_unread)
            && !logs.any(|log| log.is_unclear)
            && self.records_logins(host)
    }

    /// Whether a log shows that logins to a server are written down at all.
    fn records_logins(&self, host: &str) -> bool {
        let mut logs = self.logs.iter().filter(|log| log.server.name == host);
        logs.any(|log| !log.server.logins.is_empty() || !log.server.others.is_empty())
    }

    fn silence(&self, host: &str) -> Option<Silence> {
        let days = self.days(host);
        Some(Silence {
            days: Days::of(&days)?,
            logged_days: days.len(),
            certain: self.is_certain(host),
        })
    }

    /// The days that the logs of every server cover.
    fn covered_by_all(&self) -> Option<Silence> {
        let hosts: BTreeSet<&str> = self.logs.iter().map(|log| &*log.server.name).collect();
        let all = hosts.iter().map(|host| self.days(host));
        let shared = all
            .filter(|days| !days.is_empty())
            .reduce(|one, other| &one & &other)?;
        let mut told = hosts.iter().filter(|host| !self.days(host).is_empty());
        Some(Silence {
            days: Days::of(&shared)?,
            logged_days: shared.len(),
            certain: self.unread.is_empty() && told.all(|host| self.is_certain(host)),
        })
    }

    /// The servers of which nothing is known, when there are logs of others.
    fn without_log(&self) -> Vec<Remark> {
        let mut hosts: Vec<&str> = Vec::new();
        for account in self.accounts {
            if !hosts.contains(&&*account.host) && self.days(&account.host).is_empty() {
                hosts.push(&account.host);
            }
        }
        if self.logs.is_empty() && self.unread.is_empty() {
            return Vec::new();
        }
        let tell = |host: &str| {
            let host = text::name(host);
            Remark::note(format!(
                "there is no log of sshd on {host}, so nothing is known of its logins"
            ))
        };
        hosts.into_iter().map(tell).collect()
    }

    fn coverage(&self) -> Vec<Coverage> {
        let mut hosts: Vec<&str> = Vec::new();
        for log in self.logs {
            let name = log.server.name.as_str();
            if !hosts.contains(&name) {
                hosts.push(name);
            }
        }
        let coverage = hosts.into_iter().filter_map(|host| {
            let logs: Vec<_> = self
                .logs
                .iter()
                .filter(|log| log.server.name == host)
                .collect();
            let days: BTreeSet<Date> = logs
                .iter()
                .flat_map(|log| &log.server.days)
                .copied()
                .collect();
            if !logs.iter().any(|log| log.server.has_sshd) {
                return None;
            }
            let silent = gaps(days.iter()).into_iter();
            Some(Coverage {
                host: host.to_owned(),
                days: Days::of(&days)?,
                logged_days: days.len(),
                logins: logs
                    .iter()
                    .flat_map(|log| &log.server.logins)
                    .map(|l| l.count)
                    .sum(),
                other_logins: logs
                    .iter()
                    .flat_map(|log| log.server.others.values())
                    .map(|other| other.count)
                    .sum(),
                silent: silent.map(|(first, last)| Days { first, last }).collect(),
                year_guessed: logs.iter().any(|log| log.is_year_guessed),
            })
        });
        coverage.collect()
    }
}

impl Access {
    pub(crate) fn new(user: String, host: String) -> Self {
        Self {
            user,
            host,
            listed: None,
            file: None,
            line: None,
            limits: Vec::new(),
            allows: Vec::new(),
            until: None,
            refused: None,
            unclear: None,
            by_certificate: false,
            is_authority: false,
            last_used: None,
            no_proof: None,
            other_logins: None,
        }
    }

    /// Whether two lines of one account say the same.
    fn is_same_as(&self, other: &Self) -> bool {
        (&self.limits, &self.allows, &self.until, &self.refused)
            == (&other.limits, &other.allows, &other.until, &other.refused)
            && self.unclear == other.unclear
            && self.by_certificate == other.by_certificate
            && self.is_authority == other.is_authority
    }
}

fn strength(key: &PublicKey) -> Option<Finding> {
    match key.bits {
        _ if key.is_dsa() => Some(Finding::weak(
            "dsa",
            "DSA, which OpenSSH dropped, replace it",
        )),
        Some(bits) if key.is_rsa() && bits < SHORTEST_RSA => Some(Finding::weak(
            "short-rsa",
            "RSA under 2048 bits, replace it",
        )),
        Some(bits) if key.is_rsa() && bits < GOOD_RSA => {
            Some(Finding::note("medium-rsa", "RSA under 3072 bits"))
        }
        _ => None,
    }
}

/// Logins in the order of their lines.
fn sorted(logins: &[Last]) -> impl Iterator<Item = &Last> {
    let mut logins: Vec<_> = logins.iter().collect();
    logins.sort_by_key(|last| last.line);
    logins.into_iter()
}

fn signed(certificate: &Certificate) -> Signed {
    Signed {
        id: certificate.id.clone(),
        principals: certificate.principals.clone(),
        until: certificate.until.map(day),
        authority: certificate.authority.to_string(),
    }
}

pub(crate) fn day(time: Timestamp) -> String {
    utc_day(time).to_string()
}

pub(crate) fn raw(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}

fn named(directory: &Directory, key: &LocalKey) -> Vec<Named> {
    let beside = beside(&key.path);
    let of_key = directory
        .config
        .named
        .iter()
        .filter(|named| match &named.key {
            Target::Inside(path) => {
                *path == key.path || *path == beside || crate::directory::beside(path) == key.path
            }
            Target::Outside | Target::Varies => false,
        });
    of_key.map(name).collect()
}

fn name(named: &crate::config::Named) -> Named {
    Named {
        hosts: named.hosts.clone(),
        key: named.written.clone(),
        file: raw(&named.file),
        line: named.line,
    }
}

/// The keys in the config that are not there, and those that were not looked
/// for.
fn missing(directory: &Directory) -> (Vec<Named>, Vec<Remark>) {
    let mut missing = Vec::new();
    let mut remarks = Vec::new();
    for key in &directory.config.named {
        let why = match &key.key {
            Target::Inside(path) => {
                if !directory.files.contains(path) && !directory.files.contains(&beside(path)) {
                    missing.push(name(key));
                }
                continue;
            }
            Target::Outside => "it is outside of the directory",
            Target::Varies => "it differs for each connection",
        };
        remarks.push(format!(
            "did not look for {}: {why}",
            text::name(&key.written)
        ));
    }
    for include in &directory.config.outside {
        let include = text::name(include);
        remarks.push(format!(
            "did not read the config {include}: it is outside of the directory"
        ));
    }
    let mut remarks: Vec<_> = remarks.into_iter().map(Remark::note).collect();
    remarks.dedup();
    for (path, error) in &directory.config.unreadable {
        remarks.push(Remark::unread(path, error));
    }
    if directory.config.is_too_deep {
        let text = "stopped reading the config: its includes go too deep or in a circle";
        remarks.push(Remark::failure(text.to_owned()));
    }
    (missing, remarks)
}
