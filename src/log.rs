//! Finds the logins of sshd in a log, and which days the log covers.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, BufRead, BufReader, Read};

use flate2::bufread::MultiGzDecoder;
use jiff::civil::Date;

use crate::public::Fingerprint;
use crate::time::{Stamp, Written, day_of, parse, place, year};

const LONGEST_LINE: usize = 64 << 10;
/// More servers or users than this in one log is not a log of logins.
const MOST: usize = 100_000;
/// Sessions follow their login at once, so only the last ones can wait.
const MOST_WAITING: usize = 4096;
const BUFFER: usize = 256 << 10;
/// A month and day that are this much earlier than the line before are in the
/// next year. A smaller step back is a clock that was set.
const HALF_A_YEAR: i16 = 180;
/// From January 1 to December 31, which is one day back.
const LONGEST_STEP: i16 = 364;

/// A login that names its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    pub from: String,
    pub key: Fingerprint,
    pub title: String,
    /// The authority, when a certificate was used.
    pub authority: Option<Fingerprint>,
    pub authority_title: String,
}

/// The last time that something happened, and how often it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Last {
    pub count: u64,
    pub at: Stamp,
    pub line: u64,
    pub login: Login,
}

/// The logins of one user that do not name a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Other {
    pub count: u64,
    pub at: Stamp,
}

/// What a log says about one server.
#[derive(Debug, Default)]
pub struct Server {
    pub name: String,
    pub days: BTreeSet<Date>,
    /// Whether sshd wrote at least one line.
    pub has_sshd: bool,
    pub logins: Vec<Last>,
    pub others: HashMap<String, Other>,
    /// Logins that name no key by SHA-256.
    pub nameless: Option<Count>,
    /// Logins in a line that is not understood.
    pub strange: Option<Count>,
}

/// How many lines there are, and the first.
pub type Count = (u64, u64);

/// What was read from one file.
#[derive(Debug, Default)]
pub struct Log {
    pub servers: Vec<Server>,
    pub is_year_guessed: bool,
    /// The first line without a year that does not follow the one before it, so
    /// that a guess of the year is weak.
    pub jump: Option<u64>,
    /// Logins in a line that does not even tell its server.
    pub strange: Option<Count>,
}

#[derive(Clone, Copy)]
enum Moment {
    Full(Stamp),
    /// The days without a year are counted from the end of their stretch.
    Partial {
        stretch: usize,
        turns: i16,
        written: Written,
    },
}

/// A day as it is written: the stretch and turn of a log without years, or the
/// year.
type Day = (Option<usize>, i16, i8, i8);

impl Moment {
    fn day(self) -> Day {
        match self {
            Self::Full(stamp) => {
                let day = stamp.local.date();
                (None, day.year(), day.month(), day.day())
            }
            Self::Partial {
                stretch,
                turns,
                written,
            } => {
                let (month, day, _) = written.in_year();
                (Some(stretch), turns, month, day)
            }
        }
    }

    /// Whether it is surely earlier than another one of the same file.
    fn is_before(self, other: Self) -> bool {
        match (self, other) {
            (Self::Full(one), Self::Full(other)) => one.universal() < other.universal(),
            (
                Self::Partial {
                    stretch,
                    turns,
                    written,
                },
                Self::Partial {
                    stretch: other,
                    turns: other_turns,
                    written: other_written,
                },
            ) if stretch == other => {
                (turns, written.in_year()) < (other_turns, other_written.in_year())
            }
            _ => false,
        }
    }
}

/// Lines without a year in a row, which end at a known date.
struct Stretch {
    /// How often a new year began.
    turns: i16,
    month: i8,
    day: i8,
    until: Option<Date>,
}

/// The user, the key and the authority of a login.
type Identity = (String, Fingerprint, Option<Fingerprint>);

#[derive(Default)]
struct Raw {
    name: Vec<u8>,
    /// The first moment of each day, by the way in which it is written.
    days: BTreeMap<Day, Moment>,
    day: Option<Day>,
    has_sshd: bool,
    logins: HashMap<Identity, (u64, Moment, u64, Login)>,
    others: HashMap<String, (u64, Moment)>,
    nameless: Option<Count>,
    strange: Option<Count>,
}

#[derive(Default)]
struct Scan {
    servers: Vec<Raw>,
    places: HashMap<Vec<u8>, usize>,
    current: usize,
    stretches: Vec<Stretch>,
    log: Log,
    entries: usize,
    /// The processes that wrote about a login, of which the session can follow.
    accepted: VecDeque<(usize, u32)>,
}

/// Unpacks what gzip packed, and refuses the forms that are not read.
pub fn unpack<'a>(source: impl Read + 'a) -> io::Result<(Box<dyn BufRead + 'a>, Option<u32>)> {
    let mut source = BufReader::with_capacity(BUFFER, source);
    let start = source.fill_buf()?;
    let refused = match start {
        [0x1f, 0x8b, ..] => {
            let packed = MultiGzDecoder::new(source);
            let time = packed.header().map_or(0, flate2::GzHeader::mtime);
            let lines = BufReader::with_capacity(BUFFER, packed);
            return Ok((Box::new(lines), (time > 0).then_some(time)));
        }
        [0xfd, b'7', b'z', b'X', b'Z', ..] => "it is packed by xz. Unpack it first",
        [0x28, 0xb5, 0x2f, 0xfd, ..] => "it is packed by zstd. Unpack it first",
        [b'B', b'Z', b'h', ..] => "it is packed by bzip2. Unpack it first",
        [b'L', b'P', b'K', b'S', b'H', b'H', b'R', b'H', ..] => {
            "it is a journal. Write it as text with journalctl --file and -o short-iso"
        }
        _ => return Ok((Box::new(source), None)),
    };
    Err(io::Error::other(refused))
}

/// Reads a log. `written` is the day on which it was last changed, for logs
/// without a year.
pub fn read(mut source: impl BufRead, written: Date) -> io::Result<Log> {
    let mut scan = Scan::default();
    let mut line = Vec::new();
    let mut number = 0;
    while next_line(&mut source, &mut line)? {
        number += 1;
        scan.line(&line, number);
        if scan.entries > MOST {
            return Err(io::Error::other(
                "it names more than 100,000 servers and users",
            ));
        }
    }
    Ok(scan.finish(written))
}

/// Reads one line and drops what is beyond the limit, which no login has.
fn next_line(source: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<bool> {
    line.clear();
    let mut is_read = false;
    loop {
        let buffer = source.fill_buf()?;
        if buffer.is_empty() {
            return Ok(is_read);
        }
        is_read = true;
        let end = buffer.iter().position(|byte| *byte == b'\n');
        let length = end.unwrap_or(buffer.len());
        let room = LONGEST_LINE - line.len();
        line.extend(&buffer[..length.min(room)]);
        source.consume(end.map_or(length, |end| end + 1));
        if end.is_some() {
            return Ok(true);
        }
    }
}

fn count(counter: &mut Option<Count>, line: u64) {
    counter.get_or_insert((0, line)).0 += 1;
}

impl Scan {
    fn line(&mut self, line: &[u8], number: u64) {
        let parsed = parse(line).and_then(|(time, rest)| {
            let rest = rest.strip_prefix(b" ")?.trim_ascii_start();
            let (server, message) = word(rest)?;
            Some((time, server, message))
        });
        let Some((time, server, message)) = parsed else {
            let marks = [&b"Accepted publickey for "[..], b"Partial publickey for "];
            if marks
                .iter()
                .any(|mark| line.windows(mark.len()).any(|part| part == *mark))
            {
                count(&mut self.log.strange, number);
            }
            return;
        };
        let moment = self.moment(time, number);
        let is_other = self
            .servers
            .get(self.current)
            .is_none_or(|raw| raw.name != server);
        if is_other {
            self.enter(server);
        }
        let raw = &mut self.servers[self.current];
        let day = moment.day();
        // Most lines are of the same day as the one before.
        if raw.day != Some(day) {
            raw.day = Some(day);
            raw.days.entry(day).or_insert(moment);
        }
        if let Some((process, message)) = of_sshd(message) {
            raw.has_sshd = true;
            self.message(process, message, moment, number);
        } else if is_login_of_another(message) {
            count(&mut raw.strange, number);
        }
    }

    fn enter(&mut self, server: &[u8]) {
        if let Some(place) = self.places.get(server) {
            self.current = *place;
            return;
        }
        self.current = self.servers.len();
        self.places.insert(server.to_vec(), self.current);
        self.entries += 1;
        self.servers.push(Raw {
            name: server.to_vec(),
            ..Raw::default()
        });
    }

    fn moment(&mut self, written: Written, number: u64) -> Moment {
        let (month, day) = match written {
            Written::Full(stamp) => {
                if let Some(open) = self
                    .stretches
                    .last_mut()
                    .filter(|open| open.until.is_none())
                {
                    open.until = Some(stamp.local.date());
                }
                return Moment::Full(stamp);
            }
            Written::WithoutYear { month, day, .. } => (month, day),
        };
        match self.stretches.last_mut() {
            Some(last) if last.until.is_none() => {}
            // Servers with and without years in one log take turns.
            Some(last) if (last.month, last.day) == (month, day) => last.until = None,
            _ => self.stretches.push(Stretch {
                turns: 0,
                month,
                day,
                until: None,
            }),
        }
        let stretch = self.stretches.len() - 1;
        let open = &mut self.stretches[stretch];
        let step = place(month, day) - place(open.month, open.day);
        // Clocks of several servers go over New Year one by one.
        if step < -HALF_A_YEAR {
            open.turns = open.turns.saturating_add(1);
        } else if step == LONGEST_STEP {
            open.turns = open.turns.saturating_sub(1);
        } else if !(-1..=HALF_A_YEAR).contains(&step) && self.log.jump.is_none() {
            self.log.jump = Some(number);
        }
        (open.month, open.day) = (month, day);
        Moment::Partial {
            stretch,
            turns: open.turns,
            written,
        }
    }

    fn message(&mut self, process: u32, message: &[u8], moment: Moment, number: u64) {
        // Some systems write the same message once and add how often it came.
        let repeated = message.strip_prefix(b"message repeated ").and_then(|rest| {
            let start = rest.windows(3).position(|part| part == b"[ A")?;
            rest[start + 2..].strip_suffix(b"]")
        });
        let message = repeated.unwrap_or(message);
        if let Some(user) = session(message) {
            // A server that writes only errors shows no login but its session.
            let place = (self.current, process);
            match self.accepted.iter().rposition(|known| *known == place) {
                Some(index) => _ = self.accepted.remove(index),
                None => self.other(user, moment),
            }
            return;
        }
        let accepted = message.strip_prefix(b"Accepted ");
        let partial = message.strip_prefix(b"Partial ");
        let Some((method, rest)) = accepted.or(partial).and_then(word) else {
            return;
        };
        if accepted.is_some() {
            if self.accepted.len() == MOST_WAITING {
                self.accepted.pop_front();
            }
            self.accepted.push_back((self.current, process));
        }
        if method != b"publickey" {
            let user = rest
                .strip_prefix(b"for ")
                .and_then(word)
                .map(|(user, _)| user);
            if let (Some(user), Some(_)) = (user, accepted) {
                self.other(user, moment);
            }
            return;
        }
        let raw = &mut self.servers[self.current];
        match login(rest) {
            Meaning::Login(login) => {
                let identity = (login.user.clone(), login.key, login.authority);
                let entry = raw.logins.entry(identity).or_insert_with(|| {
                    self.entries += 1;
                    (0, moment, number, login.clone())
                });
                entry.0 += 1;
                if !moment.is_before(entry.1) {
                    *entry = (entry.0, moment, number, login);
                }
            }
            Meaning::Nameless => count(&mut raw.nameless, number),
            Meaning::Strange => count(&mut raw.strange, number),
        }
    }

    /// Counts a login that names no key.
    fn other(&mut self, user: &[u8], moment: Moment) {
        let user = String::from_utf8_lossy(user).into_owned();
        let others = &mut self.servers[self.current].others;
        let entry = others.entry(user).or_insert_with(|| {
            self.entries += 1;
            (0, moment)
        });
        entry.0 += 1;
        if !moment.is_before(entry.1) {
            entry.1 = moment;
        }
    }

    fn finish(self, written: Date) -> Log {
        let resolve = |moment: Moment| match moment {
            Moment::Full(stamp) => stamp,
            Moment::Partial {
                stretch,
                turns,
                written: time,
            } => {
                let stretch = &self.stretches[stretch];
                let last = year(stretch.month, stretch.day, stretch.until.unwrap_or(written));
                let Written::WithoutYear { month, day, time } = time else {
                    unreachable!("only a time without a year is partial")
                };
                let day = day_of(last.saturating_sub(stretch.turns - turns), month, day);
                Stamp {
                    local: day.to_datetime(time),
                    offset: None,
                }
            }
        };
        let servers = self.servers.into_iter().map(|raw| Server {
            name: String::from_utf8_lossy(&raw.name).into_owned(),
            days: raw
                .days
                .values()
                .map(|day| resolve(*day).local.date())
                .collect(),
            has_sshd: raw.has_sshd,
            nameless: raw.nameless,
            strange: raw.strange,
            logins: raw
                .logins
                .into_values()
                .map(|(count, at, line, login)| Last {
                    count,
                    at: resolve(at),
                    line,
                    login,
                })
                .collect(),
            others: raw
                .others
                .into_iter()
                .map(|(user, (count, at))| {
                    (
                        user,
                        Other {
                            count,
                            at: resolve(at),
                        },
                    )
                })
                .collect(),
        });
        Log {
            servers: servers.collect(),
            is_year_guessed: !self.stretches.is_empty(),
            jump: self.log.jump.filter(|_| !self.stretches.is_empty()),
            ..self.log
        }
    }
}

fn word(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = text.iter().position(|byte| *byte == b' ')?;
    Some((&text[..end], text[end..].trim_ascii_start()))
}

/// The message of a line that sshd wrote. The name of the program stands at a
/// fixed place, so that text from a stranger further on cannot pass for it. The
/// number of the process comes along, or 0.
fn of_sshd(line: &[u8]) -> Option<(u32, &[u8])> {
    let (mut program, mut message) = word(line)?;
    // BusyBox writes the facility and the level before the program.
    if !program.ends_with(b":") && program.contains(&b'.') {
        (program, message) = word(message)?;
    }
    let program = program.strip_suffix(b":")?;
    let (name, process) = match program.strip_suffix(b"]") {
        Some(numbered) => {
            let start = numbered.iter().position(|byte| *byte == b'[')?;
            let process = std::str::from_utf8(&numbered[start + 1..]).ok();
            let process = process.and_then(|process| process.parse().ok());
            (&numbered[..start], process.unwrap_or(0))
        }
        None => (program, 0),
    };
    let name = name.rsplit(|byte| *byte == b'/').next()?;
    if !matches!(name, b"sshd" | b"sshd-session" | b"sshd-auth") {
        return None;
    }
    // Solaris writes a number of its own before the message.
    let message = match message.strip_prefix(b"[ID ") {
        Some(numbered) => {
            let end = numbered.iter().position(|byte| *byte == b']')?;
            numbered[end + 1..].trim_ascii_start()
        }
        None => message,
    };
    Some((process, message))
}

/// The user of a line of PAM about a session that begins:
/// `pam_unix(sshd:session): session opened for user root(uid=0) by ...`.
fn session(message: &[u8]) -> Option<&[u8]> {
    const OPENED: &[u8] = b"): session opened for user ";
    let rest = message.strip_prefix(b"pam_unix(")?;
    let end = rest.iter().position(|byte| *byte == b')')?;
    let user = rest[end..].strip_prefix(OPENED)?;
    let end = user.iter().position(|byte| matches!(byte, b' ' | b'('));
    Some(&user[..end.unwrap_or(user.len())]).filter(|user| !user.is_empty())
}

/// Whether a login stands where the message of a program that is not known here
/// starts. It is not believed, and not passed over either.
fn is_login_of_another(line: &[u8]) -> bool {
    let behind = word(line).map(|(_, rest)| rest);
    let has_level = line
        .iter()
        .take_while(|byte| !b" :".contains(byte))
        .any(|byte| *byte == b'.');
    let further = behind
        .filter(|_| has_level)
        .and_then(word)
        .map(|(_, rest)| rest);
    let starts = [Some(line), behind, further];
    let marks = [&b"Accepted publickey for "[..], b"Partial publickey for "];
    let starts = starts.into_iter().flatten();
    starts
        .into_iter()
        .any(|start| marks.iter().any(|mark| start.starts_with(mark)))
}

enum Meaning {
    Login(Login),
    Nameless,
    Strange,
}

/// Reads `for USER from ADDRESS port PORT ssh2: KIND SHA256:...`, with the
/// certificate and its authority behind it.
fn login(text: &[u8]) -> Meaning {
    let text = String::from_utf8_lossy(text);
    let Some(text) = text.strip_prefix("for ") else {
        return Meaning::Strange;
    };
    let words: Vec<&str> = text.split(' ').collect();
    let [user, "from", from, "port", _, protocol, key @ ..] = words.as_slice() else {
        return Meaning::Strange;
    };
    if !matches!(*protocol, "ssh2" | "ssh2:") {
        return Meaning::Strange;
    }
    let [kind, fingerprint, rest @ ..] = key else {
        return Meaning::Nameless;
    };
    let Some(key) = Fingerprint::parse(fingerprint.as_bytes()) else {
        return Meaning::Nameless;
    };
    let title = kind.strip_suffix("-CERT");
    let signed = title.and_then(|_| match rest {
        [.., "CA", kind, authority] => Some((Fingerprint::parse(authority.as_bytes())?, *kind)),
        _ => None,
    });
    if title.is_some() && signed.is_none() {
        return Meaning::Strange;
    }
    Meaning::Login(Login {
        user: (*user).to_owned(),
        from: (*from).to_owned(),
        key,
        title: title.unwrap_or(kind).to_ascii_lowercase(),
        authority: signed.map(|(authority, _)| authority),
        authority_title: signed.map_or_else(String::new, |(_, kind)| kind.to_ascii_lowercase()),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use jiff::civil::date;
    use proptest::prelude::*;

    use super::*;

    const KEY: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const OTHER: &str = "SHA256:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn accepted(rest: &str) -> String {
        format!("sshd[1]: Accepted publickey for root from 192.0.2.1 port 9 {rest}")
    }

    fn log(lines: &[String]) -> Log {
        read(lines.join("\n").as_bytes(), date(2026, 12, 28)).unwrap()
    }

    fn doubt(log: &Log) -> Option<Count> {
        log.strange.or(log.servers.first()?.strange)
    }

    fn times(log: &Log) -> Vec<String> {
        let logins = log.servers.iter().flat_map(|server| &server.logins);
        let mut times: Vec<_> = logins.map(|last| last.at.to_string()).collect();
        times.sort();
        times
    }

    #[test]
    fn reads_what_each_syslog_writes() {
        let message = accepted(&format!("ssh2: ED25519 {KEY}"));
        for line in [
            format!("Dec 27 18:46:41 web1 {message}"),
            format!("Dec 27 18:46:41 web1 auth.info {message}"),
            format!("Dec 27 18:46:41 web1 local0.info {message}"),
            format!("Dec 27 18:46:41 web1 /usr/sbin/{message}"),
            format!(
                "Dec 27 18:46:41 web1 {}]",
                message.replace("]: ", "]: message repeated 2 times: [ ")
            ),
            format!("2026-12-27T18:46:41 web1 {message}"),
            format!(
                "Dec 27 18:46:41 web1 {}",
                message.replace("]: ", "]: [ID 800047 auth.info] ")
            ),
            format!(
                "Dec 27 18:46:41 web1 {}",
                message.replace("sshd[1]", "sshd-session[1]")
            ),
            format!(
                "Dec 27 18:46:41 web1 {}",
                message.replace("sshd[1]", "sshd")
            ),
        ] {
            let log = log(std::slice::from_ref(&line));
            assert_eq!(times(&log), ["2026-12-27T18:46:41"], "{line}");
            assert_eq!(log.servers[0].name, "web1");
            assert_eq!(log.servers[0].logins[0].login.title, "ed25519");
        }
    }

    #[test]
    fn keeps_the_last_login_and_the_number() {
        let line = |day: u8| {
            format!(
                "Dec {day} 01:00:00 web1 {}",
                accepted(&format!("ssh2: RSA {KEY}"))
            )
        };
        let log = log(&[line(10), line(12), line(11)]);
        let last = &log.servers[0].logins[0];
        assert_eq!((last.count, last.line), (3, 2));
    }

    #[test]
    fn a_certificate_names_its_authority_whatever_its_name() {
        let line = accepted(&format!(
            "ssh2: ED25519-CERT {KEY} ID a from b port 1 ssh2: RSA {KEY} (serial 7) CA RSA {OTHER}"
        ));
        let log = log(&[format!("Dec 27 18:46:41 web1 {line}")]);
        let login = &log.servers[0].logins[0].login;
        assert_eq!(login.title, "ed25519");
        assert_eq!(login.key.to_string(), KEY);
        assert_eq!(login.authority.unwrap().to_string(), OTHER);
    }

    #[test]
    fn the_last_login_is_the_last_in_every_zone() {
        let line = |time: &str| format!("{time} web1 {}", accepted(&format!("ssh2: RSA {KEY}")));
        let log = log(&[
            line("2026-12-20T05:00:00Z"),
            line("2026-12-20T09:00:00+09:00"),
        ]);
        assert_eq!(times(&log), ["2026-12-20T05:00:00Z"]);
    }

    #[test]
    fn text_from_a_stranger_is_no_login() {
        let fake = accepted(&format!("ssh2: ED25519 {KEY}"));
        let log = log(&[
            format!("Dec 27 18:46:41 web1 sshd[1]: Invalid user {fake} from 192.0.2.9 port 1"),
            format!("Dec 27 18:46:41 web1 sudo: x {fake}"),
            format!(
                "Dec 27 18:46:41 web1 sudo: {}",
                fake.replace("sshd[1]:", "x")
            ),
            format!(
                "Dec 27 18:46:41 web1 {}",
                fake.replace("Accepted", "Failed")
            ),
            format!(
                "Dec 27 18:46:41 web1 {}",
                fake.replace("Accepted", "Postponed")
            ),
        ]);
        assert_eq!(times(&log), [""; 0]);
        assert_eq!((doubt(&log), log.servers[0].nameless), (None, None));
    }

    #[test]
    fn a_login_of_another_program_is_counted_and_not_believed() {
        let line = accepted(&format!("ssh2: ED25519 {KEY}"));
        for program in [
            "cron[2]:",
            "sshd2[2]:",
            "sshd[2]",
            "local0.info mysshd[2]:",
            "",
        ] {
            let line = line.replace("sshd[1]:", program);
            let log = log(&[format!("Dec 27 18:46:41 web1 {line}")]);
            assert_eq!(times(&log), [""; 0]);
            assert_eq!(doubt(&log), Some((1, 1)), "{program}");
        }
    }

    #[test]
    fn a_certificate_without_its_authority_is_not_understood() {
        let line = accepted(&format!(
            "ssh2: ED25519-CERT {KEY} ID me (serial 0) CA RSA MD5:00"
        ));
        let log = log(&[format!("Dec 27 18:46:41 web1 {line}")]);
        assert_eq!((times(&log).len(), doubt(&log)), (0, Some((1, 1))));
    }

    #[test]
    fn servers_that_take_turns_do_not_fill_the_memory() {
        let mut scan = Scan::default();
        for number in 0..3000 {
            scan.line(b"Dec 27 18:46:41 web1 cron: hello", number);
            scan.line(b"Dec 27 18:46:41 web2 cron: hello", number);
            scan.line(b"2026-12-27T18:46:41Z web3 cron: hello", number);
        }
        let days: usize = scan.servers.iter().map(|raw| raw.days.len()).sum();
        assert_eq!((days, scan.stretches.len()), (3, 1));
    }

    #[test]
    fn counts_the_logins_that_it_cannot_compare() {
        let log = log(&[
            format!("Dec 27 18:46:41 web1 {}", accepted("ssh2")),
            format!("Dec 27 18:46:41 web1 {}", accepted("ssh2: RSA 00:11:22")),
            accepted(&format!("ssh2: RSA {KEY}")),
            "Dec 27 18:46:41 web1 sshd[1]: Accepted publickey at last".into(),
            "Dec 27 18:46:41 web1 sshd[1]: Accepted password for root from ::1 port 9 ssh2".into(),
        ]);
        assert_eq!(log.servers[0].nameless, Some((2, 1)));
        assert_eq!(log.strange, Some((1, 3)));
        assert_eq!(log.servers[0].strange, Some((1, 4)));
        assert_eq!(log.servers[0].others["root"].count, 1);
    }

    #[test]
    fn the_year_goes_back_over_new_year() {
        let line = |day: &str, key| {
            format!(
                "{day} 01:00:00 web1 {}",
                accepted(&format!("ssh2: RSA {key}"))
            )
        };
        let log = log(&[line("Nov 30", KEY), line("Jan  2", OTHER)]);
        assert_eq!(times(&log), ["2025-11-30T01:00:00", "2026-01-02T01:00:00"]);
        assert!(log.is_year_guessed && log.jump.is_none());
    }

    #[test]
    fn a_later_line_with_a_year_dates_those_before_it() {
        let lines = [
            format!(
                "Nov 30 01:00:00 web1 {}",
                accepted(&format!("ssh2: RSA {KEY}"))
            ),
            format!(
                "2023-12-02T01:00:00Z web1 {}",
                accepted(&format!("ssh2: RSA {OTHER}"))
            ),
        ];
        assert_eq!(
            times(&log(&lines)),
            ["2023-11-30T01:00:00", "2023-12-02T01:00:00Z"]
        );
    }

    #[test]
    fn servers_can_be_a_day_apart_without_years() {
        let line = |day: &str| {
            format!(
                "{day} 01:00:00 web1 {}",
                accepted(&format!("ssh2: RSA {KEY}"))
            )
        };
        for (month, days) in [
            (1, ["Apr 30", "May  1", "Apr 30"]),
            (2, ["Feb 28", "Mar  1", "Feb 28"]),
            (3, ["Dec 31", "Jan  1", "Dec 31"]),
        ] {
            let log = log(&days.map(line));
            assert_eq!(log.jump, None, "{month}");
        }
        let at = |day: &str, key| {
            format!(
                "{day} 01:00:00 web1 {}",
                accepted(&format!("ssh2: RSA {key}"))
            )
        };
        for last in ["Dec 31", "Jan  1"] {
            let lines = [
                at("Dec 30", KEY),
                line("Dec 31").replace(KEY, OTHER),
                "Jan  1 00:00:00 web1 a: b".to_owned(),
                "Dec 31 23:59:59 web2 a: b".to_owned(),
                format!("{last} 00:00:01 web1 a: b"),
            ];
            let log = read(lines.join("\n").as_bytes(), date(2026, 1, 1)).unwrap();
            assert_eq!(
                times(&log),
                ["2025-12-30T01:00:00", "2025-12-31T01:00:00"],
                "{last}"
            );
            assert_eq!(log.jump, None);
        }
    }

    #[test]
    fn a_session_without_a_login_is_a_login_without_a_key() {
        let opened = |process: u32, rest: &str| {
            format!("Dec 27 18:46:41 web1 sshd[{process}]: pam_unix(sshd:session): session {rest}")
        };
        let log = log(&[
            format!("Dec 27 18:46:41 web1 {}", accepted(&format!("ssh2: RSA {KEY}"))),
            "Dec 27 18:46:41 web2 sshd[1]: pam_unix(sshd:session): session opened for user root by x".into(),
            opened(1, "opened for user root(uid=0) by (uid=0)"),
            opened(1, "opened for user again(uid=0) by (uid=0)"),
            opened(1, "closed for user root"),
            opened(2, "opened for user root by (uid=0)"),
            opened(3, "opened for user ops(uid=7) by ops(uid=0)"),
            "Dec 27 18:46:41 web1 su[4]: pam_unix(su:session): session opened for user root by x".into(),
        ]);
        let count = |server: usize, user: &str| {
            log.servers[server]
                .others
                .get(user)
                .map(|other| other.count)
        };
        assert_eq!((count(0, "root"), count(0, "ops")), (Some(1), Some(1)));
        assert_eq!((count(0, "again"), count(1, "root")), (Some(1), Some(1)));
        assert_eq!(log.servers[0].logins[0].count, 1);
    }

    #[test]
    fn logins_without_a_session_do_not_fill_the_memory() {
        let mut scan = Scan::default();
        for process in 0..MOST_WAITING + 9 {
            let line = accepted("ssh2").replace("[1]", &format!("[{process}]"));
            scan.line(format!("Dec 27 18:46:41 web1 {line}").as_bytes(), 1);
        }
        assert_eq!(scan.accepted.len(), MOST_WAITING);
    }

    #[test]
    fn a_clock_that_was_set_back_is_not_a_new_year() {
        let line = |day: &str| {
            format!(
                "{day} 01:00:00 web1 {}",
                accepted(&format!("ssh2: RSA {KEY}"))
            )
        };
        let log = log(&[line("Dec 20"), line("Dec  1")]);
        assert_eq!(times(&log), ["2026-12-20T01:00:00"]);
        assert_eq!(log.jump, Some(2));
    }

    #[test]
    fn a_line_without_end_does_not_fill_the_memory() {
        let mut lines = vec![b'x'; 3 * LONGEST_LINE];
        lines.extend(b"\nDec 27 18:46:41 web1 cron: hello\n");
        let log = read(lines.as_slice(), date(2026, 12, 28)).unwrap();
        assert_eq!(log.servers[0].days.len(), 1);
    }

    #[test]
    fn a_long_line_is_kept_up_to_its_limit() {
        let mut source =
            BufReader::with_capacity(1000, io::repeat(b'x').take(3 * LONGEST_LINE as u64));
        let mut line = Vec::new();
        assert!(next_line(&mut source, &mut line).unwrap());
        assert_eq!(line.len(), LONGEST_LINE);
    }

    #[test]
    fn too_many_servers_end_the_reading() {
        let lines: Vec<_> = (0..=MOST)
            .map(|n| format!("Dec 27 18:46:41 web{n} a: b"))
            .collect();
        assert!(read(lines.join("\n").as_bytes(), date(2026, 12, 28)).is_err());
    }

    #[test]
    fn unpacks_gzip_and_names_other_forms() {
        let mut packed = GzEncoder::new(Vec::new(), Compression::fast());
        packed
            .write_all(b"Dec 27 18:46:41 web1 cron: hello\n")
            .unwrap();
        let packed = packed.finish().unwrap();
        let (source, _) = unpack(packed.as_slice()).unwrap();
        assert_eq!(read(source, date(2026, 12, 28)).unwrap().servers.len(), 1);
        let (source, _) = unpack(&packed[..packed.len() - 4]).unwrap();
        assert!(read(source, date(2026, 12, 28)).is_err());
        for (start, expected) in [
            (&b"\xfd7zXZ\0"[..], "xz"),
            (b"\x28\xb5\x2f\xfd", "zstd"),
            (b"BZh9", "bzip2"),
            (b"LPKSHHRH", "journalctl"),
        ] {
            let error = unpack(start).err().unwrap().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_without_a_crash(bytes: Vec<u8>, rest: String) {
            _ = read(bytes.as_slice(), date(2026, 12, 28));
            let line = format!("Dec 27 18:46:41 web1 sshd[1]: Accepted {rest}\nJan  1 00:00:00 {rest}");
            _ = read(line.as_bytes(), date(2026, 12, 28));
        }
    }
}
