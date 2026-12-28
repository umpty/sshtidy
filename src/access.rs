//! How a line of `authorized_keys` lets a key in, and how a login used one.

use jiff::Timestamp;
use jiff::civil::DateTime;

use crate::audit::{Access, Account, Proof, day, raw};
use crate::authorized::Entry;
use crate::options::PERMITS;
use crate::public::{Certificate, Fingerprint, PublicKey};

/// In the order of `PERMITS`.
const FORBIDDEN: [&str; 5] = [
    "no-port-forwarding",
    "no-agent-forwarding",
    "no-x11-forwarding",
    "no-pty",
    "no-user-rc",
];

/// How a login used a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Way {
    Key,
    /// With a certificate of this authority.
    Certificate(Fingerprint),
    /// The key signed the certificate of another one.
    Signs,
}

#[derive(Clone)]
pub(crate) struct Used {
    pub(crate) user: String,
    pub(crate) host: String,
    pub(crate) way: Way,
    pub(crate) at: DateTime,
    pub(crate) proof: Proof,
}

impl Used {
    pub(crate) fn is_to(&self, account: &Account) -> bool {
        self.host == account.host && account.user == self.user
    }

    /// The last of several, with the number of all of them.
    pub(crate) fn last<'a>(logins: impl Iterator<Item = &'a Self> + Clone) -> Option<Self> {
        let count = logins.clone().map(|login| login.proof.logins).sum();
        let mut last = logins.max_by_key(|login| login.at)?.clone();
        last.proof.logins = count;
        Some(last)
    }
}

/// A line of `authorized_keys` and a key that it may let in.
pub(crate) struct Listed<'a> {
    pub(crate) account: &'a Account,
    pub(crate) entry: &'a Entry,
    pub(crate) key: &'a PublicKey,
    pub(crate) now: Timestamp,
}

impl Listed<'_> {
    /// The ways in which the line lets the key in: by the key itself, by each
    /// certificate that is here, or by one that a login shows.
    pub(crate) fn ways(&self, certificates: &[Certificate], logins: &[Used]) -> Vec<(Way, Access)> {
        let signer = self.entry.key.fingerprint;
        let is_same = signer == self.key.fingerprint;
        if !self.entry.options.is_authority {
            let way = is_same.then(|| (Way::Key, self.access(Way::Key, None)));
            return way.into_iter().collect();
        }
        if is_same {
            return vec![(Way::Signs, self.access(Way::Signs, None))];
        }
        let way = Way::Certificate(signer);
        let mut ways: Vec<_> = certificates
            .iter()
            .filter(|certificate| {
                certificate.authority == signer
                    && self.entry.accepts(certificate, &self.account.user)
            })
            .map(|certificate| (way, self.access(way, Some(certificate))))
            .collect();
        let is_used = |login: &Used| login.way == way && login.is_to(self.account);
        if ways.is_empty() && logins.iter().any(is_used) {
            ways.push((way, self.access(way, None)));
        }
        ways
    }

    fn access(&self, way: Way, certificate: Option<&Certificate>) -> Access {
        let options = &self.entry.options;
        let signed = certificate.map(|certificate| &certificate.options);
        let mut limits = options.limits.clone();
        for limit in signed.iter().flat_map(|signed| &signed.limits) {
            if !limits.contains(limit) {
                limits.push(limit);
            }
        }
        let mut allows = Vec::new();
        let is_given = |index: usize| {
            options.permits[index] && signed.is_none_or(|signed| signed.permits[index])
        };
        let (given, taken): (Vec<usize>, Vec<usize>) =
            (0..PERMITS.len()).partition(|index| is_given(*index));
        if options.is_restricted && !taken.is_empty() {
            limits.push("restrict");
            allows.extend(given.iter().map(|index| PERMITS[*index]));
        } else {
            limits.extend(taken.iter().map(|index| FORBIDDEN[*index]));
        }
        let is_touchless = options.is_touchless && signed.is_none_or(|signed| signed.is_touchless);
        if is_touchless && self.key.kind.starts_with("sk-") {
            allows.push("no-touch-required");
        }
        let refused = self.refused(certificate);
        let unclear = options.unclear.clone().filter(|_| refused.is_none());
        let line = options.end.map(|end| end.day.to_string());
        let own = certificate.and_then(|certificate| certificate.until);
        let until = line.into_iter().chain(own.map(day)).min();
        Access {
            listed: Some(true),
            file: Some(raw(&self.account.file)),
            line: Some(self.entry.line),
            limits,
            allows,
            until: until.filter(|_| refused.is_none()),
            refused,
            unclear,
            by_certificate: matches!(way, Way::Certificate(_)),
            is_authority: way == Way::Signs,
            ..Access::new(self.account.user.clone(), self.account.host.clone())
        }
    }

    fn refused(&self, certificate: Option<&Certificate>) -> Option<String> {
        let options = &self.entry.options;
        if let Some(refusal) = &options.refused {
            return Some(refusal.reason.clone());
        }
        if let Some(end) = options.end.filter(|end| end.surely < self.now) {
            return Some(format!("expired on {}", end.day));
        }
        let certificate = certificate?;
        if certificate.after > self.now {
            return Some(format!(
                "its certificate starts on {}",
                day(certificate.after)
            ));
        }
        if let Some(until) = certificate.until.filter(|until| *until <= self.now) {
            return Some(format!("its certificate ended on {}", day(until)));
        }
        if let (Some(one), Some(other)) = (&options.command, &certificate.options.command)
            && one != other
        {
            return Some("its certificate has another command".to_owned());
        }
        let refusal = certificate.options.refused.as_ref();
        refusal.map(|refusal| refusal.reason.clone())
    }
}
