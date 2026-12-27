//! Finds out which log belongs to which account. A log often has only the first
//! part of the name of a server.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::audit::{Account, Logs};
use crate::directory::Remark;
use crate::text;

/// Gives every log the name that the accounts of its server have, and tells
/// about a name that fits several.
pub(crate) fn join(accounts: &[Account], logs: &mut Logs) -> Vec<Remark> {
    let hosts: BTreeSet<&str> = accounts.iter().map(|account| &*account.host).collect();
    let mut remarks = Vec::new();
    let names: BTreeSet<String> = logs
        .read
        .iter()
        .map(|log| log.server.name.clone())
        .chain(logs.unread.iter().flatten().cloned())
        .collect();
    let mut found = Vec::new();
    for name in &names {
        let fitting: Vec<&str> = hosts
            .iter()
            .copied()
            .filter(|host| fits(name, host))
            .collect();
        let equal = hosts.iter().find(|host| host.eq_ignore_ascii_case(name));
        match (equal, &fitting[..]) {
            (Some(host), _) | (None, [host]) => found.push((name, *host)),
            (None, []) => {}
            (None, _) => remarks.push(unclear(name, &fitting, "the log")),
        }
    }
    // One short account name can fit the logs of several servers just as well.
    for host in &hosts {
        let equal = |name: &str| name.eq_ignore_ascii_case(host);
        let mut fitting: Vec<&str> = found
            .iter()
            .filter(|(_, other)| other == host)
            .map(|(name, _)| name.as_str())
            .collect();
        if fitting.iter().any(|name| equal(name)) {
            found.retain(|(name, other)| other != host || equal(name));
            continue;
        }
        fitting.dedup_by(|one, other| one.eq_ignore_ascii_case(other));
        if fitting.len() > 1 {
            remarks.push(unclear(host, &fitting, "the account"));
            found.retain(|(_, other)| other != host);
        }
    }
    let rename = |name: &mut String| {
        if let Some((_, host)) = found.iter().find(|(known, _)| *known == name) {
            *name = (*host).to_owned();
        }
    };
    let read = logs.read.iter_mut().map(|log| &mut log.server.name);
    read.chain(logs.unread.iter_mut().flatten())
        .for_each(rename);
    remarks.extend(unnamed(logs));
    remarks
}

/// Two servers can write the same name in their logs, which nothing here shows.
fn unnamed(logs: &Logs) -> Vec<Remark> {
    let mut files: BTreeMap<&str, usize> = BTreeMap::new();
    for log in &logs.read {
        if log.server.has_sshd && !log.is_named {
            *files.entry(&log.server.name).or_default() += 1;
        }
    }
    files.retain(|_, number| *number > 1);
    let tell = |(name, number): (&str, usize)| {
        Remark::note(format!(
            "{number} logs count as one server, because each calls itself {}",
            text::name(name)
        ))
    };
    files.into_iter().map(tell).collect()
}

fn unclear(name: &str, hosts: &[&str], what: &str) -> Remark {
    let hosts: Vec<String> = hosts.iter().map(|host| text::name(host)).collect();
    Remark::failure(format!(
        "{} in {what} can be {}, so its logins are not joined. Give the full name, as in --log \
         HOST=FILE",
        text::name(name),
        hosts.join(" or ")
    ))
}

/// `web1` and `web1.example.com` can be the same server, and two full names are
/// only the same when they are equal.
pub(crate) fn fits(one: &str, other: &str) -> bool {
    let is_short = |name: &str, full: &str| {
        let label = full.split('.').next().unwrap_or_default();
        !name.contains('.') && full.parse::<IpAddr>().is_err() && label.eq_ignore_ascii_case(name)
    };
    one.eq_ignore_ascii_case(other) || is_short(one, other) || is_short(other, one)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Logged;
    use crate::authorized::Authorized;
    use crate::log::Server;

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
            assert_eq!(fits(one, other), expected, "{one} {other}");
        }
    }

    fn joined(hosts: &[&str], names: &[&str]) -> (Vec<String>, usize) {
        let account = |host: &&str| Account {
            user: "root".to_owned(),
            host: (*host).to_owned(),
            file: "keys".into(),
            authorized: Authorized::default(),
        };
        let logged = |name: &&str| Logged {
            file: "log".into(),
            server: Server {
                name: (*name).to_owned(),
                ..Server::default()
            },
            is_year_guessed: false,
            is_unclear: false,
            is_named: false,
        };
        let accounts: Vec<_> = hosts.iter().map(account).collect();
        let mut logs = Logs {
            read: names.iter().map(logged).collect(),
            unread: Vec::new(),
        };
        let remarks = join(&accounts, &mut logs).len();
        (
            logs.read.into_iter().map(|log| log.server.name).collect(),
            remarks,
        )
    }

    #[test]
    fn a_name_that_fits_several_is_not_joined() {
        for (hosts, names, expected, remarks) in [
            (
                &["web1.a"][..],
                &["web1", "WEB1"][..],
                &["web1.a", "web1.a"][..],
                0,
            ),
            (&["web1.a", "web1.b"], &["web1"], &["web1"], 1),
            (
                &["web1.a", "web1.b"],
                &["web1.b", "web1"],
                &["web1.b", "web1"],
                1,
            ),
            (&["web1", "web1.a"], &["web1"], &["web1"], 0),
            (&["web1"], &["web1.a", "web1.b"], &["web1.a", "web1.b"], 1),
            (&["web1"], &["web1", "web1.b"], &["web1", "web1.b"], 0),
            (&["web1"], &["web2"], &["web2"], 0),
        ] {
            let expected: Vec<_> = expected.iter().map(ToString::to_string).collect();
            assert_eq!(
                joined(hosts, names),
                (expected, remarks),
                "{hosts:?} {names:?}"
            );
        }
    }
}
