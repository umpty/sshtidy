//! Brings keys, accounts and logs together. The only thing that joins them is
//! the fingerprint: names and comments prove nothing.

use std::collections::BTreeSet;
use std::path::PathBuf;

use jiff::civil::Date;
use serde::Serialize;

use crate::authorized::{Authorized, Entry};
use crate::config::Target;
use crate::directory::{Directory, Holds, LocalKey, Remark, beside};
use crate::log::{Last, Server};
use crate::private::Format;
use crate::public::{Certificate, Fingerprint, PublicKey};
use crate::text;
use crate::time::{gaps, utc_day};

const SHORTEST_RSA: u32 = 2048;
const GOOD_RSA: u32 = 3072;
const FOR_OTHERS: u32 = 0o077;
/// Days without any line that are worth to tell.
const LONG_SILENCE: i32 = 7;

/// An `authorized_keys` file and the account that it belongs to.
#[derive(Debug)]
pub struct Account {
    pub user: Option<String>,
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
    pub no_proof: Option<Days>,
    pub certificates: Vec<Signed>,
    pub config: Vec<Named>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Access {
    pub user: Option<String>,
    pub host: String,
    /// Whether the `authorized_keys` file of the account has the key. `None`
    /// when no such file was given.
    pub listed: Option<bool>,
    pub file: Option<String>,
    pub line: Option<u64>,
    pub limits: Vec<&'static str>,
    pub until: Option<String>,
    /// Whether it is a certificate that opens the account.
    pub by_certificate: bool,
    /// Whether the key signs the certificates that open the account.
    pub is_authority: bool,
    pub last_used: Option<Proof>,
    /// The days in which no login was found.
    pub no_proof: Option<Days>,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Days {
    pub first: Date,
    pub last: Date,
}

#[derive(Debug, Serialize)]
pub struct Coverage {
    pub host: String,
    #[serde(flatten)]
    pub days: Days,
    /// Logins that name their key.
    pub logins: u64,
    pub other_logins: u64,
    /// A week or more without any line.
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
    logs: &[Logged],
    mut remarks: Vec<Remark>,
) -> Report {
    let evidence = Evidence { accounts, logs };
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
    let logs = evidence.coverage();
    for log in &logs {
        if log.logins + log.other_logins == 0 {
            let host = text::name(&log.host);
            unseen.push(Remark::note(format!(
                "the log of {host} has no login of any kind, so it may not record them"
            )));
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
}

impl Evidence<'_> {
    fn local(&self, local: &LocalKey) -> Key {
        let mut findings = Vec::new();
        let mut passphrase = None;
        if let Holds::Private {
            has_passphrase,
            format,
            mode,
        } = local.holds
        {
            passphrase = Some(has_passphrase);
            if mode & FOR_OTHERS != 0 {
                let text = format!("other users can reach it, its mode is {mode:o} and not 600");
                findings.push(Finding::weak("open-permissions", text));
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
        key.accounts = self.accesses(public.fingerprint, certificates);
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
            if seen.insert(last.login.key) {
                keys.push(Key {
                    title: last.login.title.clone(),
                    fingerprint: Some(last.login.key.to_string()),
                    accounts: self.accesses(last.login.key, &[]),
                    ..Key::default()
                });
            }
        }
        keys
    }

    /// The accounts that a key opens or opened, by the files and by the logs.
    fn accesses(&self, key: Fingerprint, certificates: &[Certificate]) -> Vec<Access> {
        let mut logins = self.logins(key);
        let mut accesses: Vec<Access> = Vec::new();
        for account in self.accounts {
            let mut seen: Vec<bool> = vec![false; logins.len()];
            for entry in &account.authorized.entries {
                let Some(access) = listed(account, entry, key, certificates, &logins) else {
                    continue;
                };
                let signer = access.by_certificate.then_some(entry.key.fingerprint);
                let mut is_used = false;
                for (index, login) in logins.iter().enumerate() {
                    let is_same_way = login.authority == signer && !access.is_authority;
                    if login.is_to(account) && is_same_way {
                        is_used = true;
                        if !seen[index] {
                            seen[index] = true;
                            accesses.push(Access {
                                user: Some(login.user.clone()),
                                last_used: Some(login.proof.clone()),
                                ..access.clone()
                            });
                        }
                    }
                }
                let is_there = |other: &Access| {
                    other.host == access.host
                        && other.is_authority == access.is_authority
                        && (other.user == access.user || access.user.is_none())
                };
                if !is_used && !accesses.iter().any(is_there) {
                    accesses.push(Access {
                        no_proof: self.covered(&account.host),
                        other_logins: self.others(account),
                        ..access
                    });
                }
            }
            let mut index = 0;
            logins.retain(|_| {
                index += 1;
                !seen[index - 1]
            });
        }
        accesses.extend(logins.into_iter().map(|login| {
            let has_file = self.accounts.iter().any(|account| login.is_to(account));
            Access {
                listed: (has_file && login.authority.is_none()).then_some(false),
                by_certificate: login.authority.is_some(),
                last_used: Some(login.proof),
                ..Access::new(Some(login.user), login.host)
            }
        }));
        accesses
    }

    /// The last login with a key to each account.
    fn logins(&self, key: Fingerprint) -> Vec<Used> {
        let mut logins: Vec<(Used, &Last)> = Vec::new();
        for log in self.logs {
            for last in sorted(&log.server.logins).filter(|last| last.login.key == key) {
                let used = Used {
                    user: last.login.user.clone(),
                    host: log.server.name.clone(),
                    authority: last.login.authority,
                    proof: Proof {
                        time: last.at.to_string(),
                        logins: last.count,
                        from: last.login.from.clone(),
                        log: raw(&log.file),
                        line: last.line,
                    },
                };
                let known = logins.iter_mut().find(|(other, _)| {
                    (&other.user, other.authority) == (&used.user, used.authority)
                        && same_host(&other.host, &used.host)
                });
                match known {
                    Some((other, before)) => {
                        let logins = other.proof.logins + used.proof.logins;
                        if last.at.universal() > before.at.universal() {
                            (*other, *before) = (used, last);
                        }
                        other.proof.logins = logins;
                    }
                    None => logins.push((used, last)),
                }
            }
        }
        logins.into_iter().map(|(used, _)| used).collect()
    }

    fn others(&self, account: &Account) -> Option<OtherLogins> {
        let logs = self
            .logs
            .iter()
            .filter(|log| same_host(&log.server.name, &account.host));
        let others = logs
            .flat_map(|log| &log.server.others)
            .filter(|(user, _)| account.user.as_ref().is_none_or(|account| account == *user));
        let (mut count, mut last) = (0, None);
        for (_, other) in others {
            count += other.count;
            last = last.max(Some(other.at.local.date()));
        }
        last.map(|last| OtherLogins {
            count,
            last: last.to_string(),
        })
    }

    /// The days of the logs of one server.
    fn days(&self, host: &str) -> BTreeSet<Date> {
        let logs = self
            .logs
            .iter()
            .filter(|log| same_host(&log.server.name, host));
        let logs: Vec<_> = logs.collect();
        if !logs.iter().any(|log| log.server.has_sshd) {
            return BTreeSet::new();
        }
        logs.iter()
            .flat_map(|log| &log.server.days)
            .copied()
            .collect()
    }

    fn covered(&self, host: &str) -> Option<Days> {
        let days = self.days(host);
        Some(Days {
            first: *days.first()?,
            last: *days.last()?,
        })
    }

    /// The days that the logs of every server cover.
    fn covered_by_all(&self) -> Option<Days> {
        let all = self
            .logs
            .iter()
            .filter_map(|log| self.covered(&log.server.name));
        let shared = all.reduce(|one, other| Days {
            first: one.first.max(other.first),
            last: one.last.min(other.last),
        });
        shared.filter(|days| days.first <= days.last)
    }

    fn coverage(&self) -> Vec<Coverage> {
        let mut hosts: Vec<&str> = Vec::new();
        for log in self.logs {
            let name = log.server.name.as_str();
            if !hosts.iter().any(|host| host.eq_ignore_ascii_case(name)) {
                hosts.push(name);
            }
        }
        let coverage = hosts.into_iter().filter_map(|host| {
            let logs: Vec<_> = self
                .logs
                .iter()
                .filter(|log| log.server.name.eq_ignore_ascii_case(host))
                .collect();
            let days: BTreeSet<Date> = logs
                .iter()
                .flat_map(|log| &log.server.days)
                .copied()
                .collect();
            if !logs.iter().any(|log| log.server.has_sshd) {
                return None;
            }
            let silent = gaps(days.iter(), LONG_SILENCE).into_iter();
            Some(Coverage {
                host: host.to_owned(),
                days: Days {
                    first: *days.first()?,
                    last: *days.last()?,
                },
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

struct Used {
    user: String,
    host: String,
    authority: Option<Fingerprint>,
    proof: Proof,
}

impl Used {
    fn is_to(&self, account: &Account) -> bool {
        same_host(&self.host, &account.host)
            && account.user.as_ref().is_none_or(|user| *user == self.user)
    }
}

impl Access {
    fn new(user: Option<String>, host: String) -> Self {
        Self {
            user,
            host,
            listed: None,
            file: None,
            line: None,
            limits: Vec::new(),
            until: None,
            by_certificate: false,
            is_authority: false,
            last_used: None,
            no_proof: None,
            other_logins: None,
        }
    }
}

/// How a line of `authorized_keys` lets a key in, if it does: by the key itself,
/// by a certificate that is here, or by one that a login shows.
fn listed(
    account: &Account,
    entry: &Entry,
    key: Fingerprint,
    certificates: &[Certificate],
    logins: &[Used],
) -> Option<Access> {
    let is_same = entry.key.fingerprint == key;
    let signer = Some(entry.key.fingerprint);
    let mut until = entry.until.clone();
    let by_certificate = match &entry.authority {
        None => false,
        Some(_) if is_same => false,
        Some(authority) => {
            let user = account.user.as_deref();
            let certificate = certificates.iter().find(|certificate| {
                Some(certificate.authority) == signer && authority.accepts(certificate, user)
            });
            if let Some(end) = certificate.and_then(|certificate| certificate.until) {
                let end = day(end);
                until = Some(until.map_or(end.clone(), |until| until.min(end)));
            }
            certificate.is_some()
                || logins
                    .iter()
                    .any(|login| login.authority == signer && login.is_to(account))
        }
    };
    (is_same || by_certificate).then(|| Access {
        listed: Some(true),
        file: Some(raw(&account.file)),
        line: Some(entry.line),
        limits: entry.limits.clone(),
        until,
        by_certificate,
        is_authority: is_same && entry.authority.is_some(),
        ..Access::new(account.user.clone(), account.host.clone())
    })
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

/// `web1` and `web1.example.com` are the same server, and two full names are
/// only the same when they are equal.
fn same_host(one: &str, other: &str) -> bool {
    let is_short = |name: &str, full: &str| {
        let label = full.split('.').next().unwrap_or_default();
        !name.contains('.')
            && full.parse::<std::net::IpAddr>().is_err()
            && label.eq_ignore_ascii_case(name)
    };
    one.eq_ignore_ascii_case(other) || is_short(one, other) || is_short(other, one)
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

fn day(time: jiff::Timestamp) -> String {
    utc_day(time).to_string()
}

fn raw(path: &std::path::Path) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_name_is_the_first_part_of_a_full_one() {
        for (one, other, expected) in [
            ("web1", "WEB1", true),
            ("web1", "web1.example.com", true),
            ("web1.example.com", "web1", true),
            ("web1.example.com", "web1.example.org", false),
            ("web1", "web10.example.com", false),
            ("10", "10.0.0.1", false),
        ] {
            assert_eq!(same_host(one, other), expected, "{one} {other}");
        }
    }
}
