//! The command line: arguments in, output and exit code out.

use std::fmt::Display;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{CommandFactory, Parser};
use jiff::Timestamp;
use jiff::civil::Date;

use crate::audit::{Account, Logged, Logs, Report, audit};
use crate::authorized;
use crate::directory::{self, Remark};
use crate::hosts;
use crate::input;
use crate::log;
use crate::report::{self, Columns};
use crate::text;
use crate::time::utc_day;

const FOUND: u8 = 1;
const WRONG_USAGE: u8 = 2;
const UNFINISHED: u8 = 3;
const LARGEST_AUTHORIZED: u64 = 16 << 20;
/// How many servers of a log a message names.
const MOST_NAMES: usize = 5;
const STANDARD_INPUT: &str = "standard input";

const HELP: &str = "\
Nothing is changed and no server is contacted. A file outside of DIRECTORY is
read only when it is named here. A name before a file says whose it is. For
--authorized it is USER@HOST, by default the name of the file without .keys, .pub
or .txt. For --log it is HOST, by default the one in each line.
Write ./a=b for a file with = in its name.

LAST USED names the line of the log with the last login. A login with a
certificate is also one of the key that signed it. \"no proof\" names the days of
the log, and how many of them have a line, in which no login with the key was
found. That does not make the key unused: a server that asks for a second factor
often logs only that. \"unclear\" is the same with something in the log that could
not be read, or with a log that shows no login at all. \"no log\" means that no log
of the server was given.

A key is weak when it is DSA, RSA under 2048 bits, or a private key that other
users can reach.

--json writes one object:
  version    1
  keys       the keys in the directory
  elsewhere  keys that open an account and are not in the directory
  logs       the days that the logs cover, by server
  missing    keys that the config names and that are not there
  failures   what could not be read or compared
  notes      what was left out
https://github.com/umpty/sshtidy/blob/main/docs/json.md describes each field.

Exit codes:
  0  done. With --check also: nothing is weak
  1  something could not be read or compared. With --check: something is weak
  2  wrong usage
  3  with --check: nothing weak was found, but something could not be read

Example:
  sshtidy ~/.ssh --authorized deploy@web1=web1.keys --log web1=auth.log";

/// Shows which SSH keys still open an account, which show no sign of use and which are weak
#[derive(Debug, Parser)]
#[command(name = "sshtidy", version, after_help = HELP)]
struct Cli {
    /// The directory with the keys, such as ~/.ssh
    #[arg(required_unless_present_any = ["completions", "man"])]
    directory: Option<PathBuf>,
    #[arg(help = "The authorized_keys file of the account USER@HOST. Can be given more than once")]
    #[arg(long, short, value_name = "[ACCOUNT=]FILE", value_parser = Source::account)]
    authorized: Vec<Source>,
    /// The log of a server, also packed by gzip, or - for standard input, as from
    /// journalctl -o short-iso. Can be given more than once
    #[arg(long, short, value_name = "[HOST=]FILE", value_parser = Source::log)]
    log: Vec<Source>,
    /// Exit with 1 when a key is weak
    #[arg(long)]
    check: bool,
    /// Write JSON
    #[arg(long)]
    json: bool,
    /// Print the completion script for a shell
    #[arg(long, value_name = "SHELL", exclusive = true)]
    completions: Option<clap_complete::Shell>,
    /// Print the manual page
    #[arg(long, exclusive = true)]
    man: bool,
}

/// A file and whose it is.
#[derive(Debug, Clone)]
struct Source {
    name: Option<String>,
    path: PathBuf,
}

fn is_name(text: &str) -> bool {
    let is_part = |byte: u8| byte.is_ascii_alphanumeric() || b"._-@:".contains(&byte);
    !text.is_empty() && text.bytes().all(is_part) && !text.starts_with('@') && !text.ends_with('@')
}

impl Source {
    fn split(argument: &str) -> Result<Self, String> {
        let (name, path) = match argument.split_once('=') {
            Some((name, path)) if is_name(name) => (Some(name.to_owned()), path),
            _ => (None, argument),
        };
        if path.is_empty() {
            return Err("the file is missing".to_owned());
        }
        Ok(Self {
            name,
            path: path.into(),
        })
    }

    fn log(argument: &str) -> Result<Self, String> {
        let source = Self::split(argument)?;
        if source.name.as_ref().is_some_and(|name| name.contains('@')) {
            return Err("a log belongs to a server, so its name is HOST".to_owned());
        }
        Ok(source)
    }

    fn account(argument: &str) -> Result<Self, String> {
        let mut source = Self::split(argument)?;
        if source.name.is_none() {
            let file = source
                .path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy();
            let endings = [".keys", ".pub", ".txt"];
            let name = endings
                .iter()
                .find_map(|end| file.strip_suffix(end))
                .unwrap_or(&file);
            source.name = Some(name.to_owned()).filter(|name| is_name(name));
        }
        if source.name.as_ref().is_some_and(|name| name.contains('@')) {
            Ok(source)
        } else {
            Err("say whose it is, as in deploy@web1=FILE".to_owned())
        }
    }

    fn is_standard_input(&self) -> bool {
        self.path == Path::new("-")
    }

    fn shown(&self) -> PathBuf {
        if self.is_standard_input() {
            STANDARD_INPUT.into()
        } else {
            self.path.clone()
        }
    }
}

/// Runs the program with the arguments of the process.
pub fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return explain(&error),
    };
    if let Some(shell) = cli.completions {
        let mut script = Vec::new();
        clap_complete::generate(shell, &mut Cli::command(), "sshtidy", &mut script);
        return finish(io::stdout().write_all(&script), 0);
    }
    if cli.man {
        let mut page = Vec::new();
        let rendered = clap_mangen::Man::new(Cli::command()).render(&mut page);
        return finish(rendered.and_then(|()| io::stdout().write_all(&page)), 0);
    }
    if cli
        .authorized
        .iter()
        .chain(&cli.log)
        .filter(|source| source.is_standard_input())
        .count()
        > 1
    {
        let mut command = Cli::command();
        let message = "standard input can be read only once";
        return explain(&command.error(clap::error::ErrorKind::ArgumentConflict, message));
    }
    run(&cli)
}

/// Prints help and version to stdout, and wrong usage to stderr with the usage
/// line, which the parser leaves out for some errors.
fn explain(error: &clap::Error) -> ExitCode {
    let message = error.to_string();
    if !error.use_stderr() {
        return finish(io::stdout().write_all(message.as_bytes()), 0);
    }
    let mut stderr = io::stderr();
    let clean: Vec<String> = message.lines().map(text::clean).collect();
    _ = writeln!(stderr, "{}", clean.join("\n"));
    if !message.contains("Usage: ") {
        _ = writeln!(stderr, "\n{}", Cli::command().render_usage());
    }
    ExitCode::from(WRONG_USAGE)
}

/// Writes a message to stderr. There is nowhere to report a failure to do so.
fn complain(message: &impl Display) {
    _ = writeln!(
        io::stderr(),
        "sshtidy: {}",
        text::clean(&message.to_string())
    );
}

/// A reader that stops early has what it wanted.
fn finish(written: io::Result<()>, code: u8) -> ExitCode {
    match written {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
            complain(&format!(
                "cannot write the output: {}",
                directory::reason(&error)
            ));
            ExitCode::FAILURE
        }
        _ => ExitCode::from(code),
    }
}

fn run(cli: &Cli) -> ExitCode {
    let root = cli.directory.clone().unwrap_or_default();
    let mut remarks = Vec::new();
    let directory = match directory::read(&root) {
        Ok(directory) => directory,
        Err(error) => {
            complain(&Remark::unread(&root, &error).text);
            return ExitCode::from(if cli.check { UNFINISHED } else { FOUND });
        }
    };
    if directory.keys.is_empty() {
        remarks.push(Remark::note(format!(
            "found no key in {}",
            text::path(&root)
        )));
    }
    let accounts: Vec<_> = cli
        .authorized
        .iter()
        .filter_map(|source| account(source, &mut remarks))
        .collect();
    let mut logs = Logs::default();
    for source in &cli.log {
        logged(source, &accounts, &mut logs, &mut remarks);
    }
    let report = audit(directory, &accounts, logs, Timestamp::now(), remarks);
    let columns = if cli.authorized.is_empty() && cli.log.is_empty() {
        Columns::Keys
    } else {
        Columns::KeysAndAccounts
    };
    let mut out = BufWriter::new(io::stdout().lock());
    let written = if cli.json {
        report::json(&mut out, &report)
    } else {
        report::text(&mut out, &report, columns)
    };
    let written = written.and_then(|()| out.flush());
    report
        .failures
        .iter()
        .chain(&report.notes)
        .for_each(complain);
    finish(written, code(&report, cli.check))
}

fn code(report: &Report, is_check: bool) -> u8 {
    match (is_check, report.is_weak(), report.failures.is_empty()) {
        (true, true, _) | (false, _, false) => FOUND,
        (true, false, false) => UNFINISHED,
        (_, _, true) => 0,
    }
}

fn account(source: &Source, remarks: &mut Vec<Remark>) -> Option<Account> {
    let content = if source.is_standard_input() {
        input::take(io::stdin().lock(), LARGEST_AUTHORIZED)
    } else {
        input::read(&source.path, LARGEST_AUTHORIZED)
    };
    let file = source.shown();
    let content = match content {
        Ok(content) => content,
        Err(error) => {
            remarks.push(Remark::unread(&file, &error));
            return None;
        }
    };
    let authorized = authorized::parse(&content);
    let lines = |lines: &[u64]| {
        let first = lines.first()?;
        let count = text::count(lines.len() as u64, "line");
        Some(format!(
            "{count} of {}, the first is line {first}",
            text::path(&file)
        ))
    };
    let is_unknown = |entry: &&authorized::Entry| {
        let options = &entry.options;
        let refusal = options.refused.as_ref();
        refusal.map_or(options.unclear.is_some(), |refusal| refusal.is_unknown)
    };
    let unknown = authorized.entries.iter().filter(is_unknown);
    let unknown: Vec<u64> = unknown.map(|entry| entry.line).collect();
    if let Some(lines) = lines(&authorized.strange) {
        remarks.push(Remark::failure(format!("cannot read the key in {lines}")));
    }
    if let Some(lines) = lines(&unknown) {
        remarks.push(Remark::failure(format!(
            "cannot read the options in {lines}"
        )));
    }
    if let Some(lines) = lines(&authorized.empty) {
        remarks.push(Remark::note(format!("there is no key in {lines}")));
    }
    let (user, host) = source.name.as_ref()?.rsplit_once('@')?;
    let (user, host) = (user.to_owned(), host.to_owned());
    Some(Account {
        user,
        host,
        file,
        authorized,
    })
}

fn logged(source: &Source, accounts: &[Account], logs: &mut Logs, remarks: &mut Vec<Remark>) {
    let file = source.shown();
    let log = if source.is_standard_input() {
        read_log(io::stdin().lock(), today())
    } else {
        input::open(&source.path).and_then(|open| {
            let changed = changed(&open);
            read_log(open, changed)
        })
    };
    let mut log = match log {
        Ok(log) => log,
        Err(error) => {
            remarks.push(Remark::unread(&file, &error));
            logs.unread.push(source.name.clone());
            return;
        }
    };
    let (is_unclear, doubts) = doubts(&log, &file);
    remarks.extend(doubts);
    if let Some(name) = &source.name {
        let (remark, is_certain) = give_name(&mut log.servers, name, accounts, &file);
        remarks.extend(remark);
        if !is_certain {
            logs.unread.push(Some(name.clone()));
        }
    }
    logs.read
        .extend(log.servers.into_iter().map(|server| Logged {
            file: file.clone(),
            is_year_guessed: log.is_year_guessed,
            is_unclear: is_unclear || server.strange.or(server.nameless).is_some(),
            is_named: source.name.is_some(),
            server,
        }));
}

/// Gives the name of the user to the server in a log, and tells whether all
/// lines of that server are found. Lines of another server keep their name.
fn give_name(
    servers: &mut [log::Server],
    name: &str,
    accounts: &[Account],
    file: &Path,
) -> (Option<Remark>, bool) {
    let is_equal = |server: &log::Server| server.name.eq_ignore_ascii_case(name);
    let own: Vec<bool> = if servers.iter().any(is_equal) {
        servers.iter().map(is_equal).collect()
    } else {
        let own = servers.iter().map(|server| hosts::fits(&server.name, name));
        let own: Vec<bool> = own.collect();
        let is_one = own.iter().filter(|is_own| **is_own).count() == 1;
        own.into_iter().map(|is_own| is_own && is_one).collect()
    };
    let has_own = own.contains(&true);
    let others: Vec<usize> = (0..servers.len())
        .filter(|index| servers[*index].has_sshd && !own[*index])
        .collect();
    let is_of_another = |index: &&usize| {
        let mut others = accounts
            .iter()
            .filter(|account| !account.host.eq_ignore_ascii_case(name));
        others.any(|account| hosts::fits(&servers[**index].name, &account.host))
    };
    let strangers = others.iter().filter(|index| !is_of_another(index)).count();
    if let ([only], 1, false) = (&others[..], strangers, has_own) {
        name.clone_into(&mut servers[*only].name);
        return (None, true);
    }
    let mut names: Vec<_> = others
        .iter()
        .map(|index| text::name(&servers[*index].name))
        .collect();
    for (server, _) in servers.iter_mut().zip(own).filter(|(_, is_own)| *is_own) {
        name.clone_into(&mut server.name);
    }
    if others.is_empty() {
        return (None, true);
    }
    names.sort();
    let more = names.len().saturating_sub(MOST_NAMES);
    names.truncate(MOST_NAMES);
    let mut names = names.join(", ");
    if more > 0 {
        names = format!("{names} and {more} more");
    }
    let (file, name) = (text::path(file), text::name(name));
    if !has_own {
        let text = format!("{file} is a log of {names} and has no line of {name}");
        return (Some(Remark::failure(text)), false);
    }
    if strangers == 0 {
        let text = format!("{file} is also a log of {names}, which keeps its own name");
        return (Some(Remark::note(text)), true);
    }
    let text = format!(
        "{file} is also a log of {names}, which can be {name} under another name. Leave out \
         {name}= when it is another server"
    );
    (Some(Remark::failure(text)), false)
}

/// What was not understood in a log, and whether it can be about any server in
/// it.
fn doubts(log: &log::Log, file: &Path) -> (bool, Vec<Remark>) {
    let file = text::path(file);
    let mut remarks = Vec::new();
    let mut strange = |(number, first): log::Count, server: &str| {
        remarks.push(Remark::failure(format!(
            "cannot read {}{server} with a key in {file}, the first in line {first}",
            text::count(number, "login")
        )));
    };
    if let Some(count) = log.strange {
        strange(count, "");
    }
    let place = |server: &log::Server| match log.servers.len() {
        1 => String::new(),
        _ => format!(" to {}", text::name(&server.name)),
    };
    for server in &log.servers {
        if let Some(count) = server.strange {
            strange(count, &place(server));
        }
    }
    for server in &log.servers {
        if let Some((number, first)) = server.nameless {
            remarks.push(Remark::failure(format!(
                "cannot compare {}{} in {file}, the first in line {first}: the key has no SHA256 \
                 name",
                text::count(number, "login"),
                place(server)
            )));
        }
    }
    if let Some(line) = log.jump {
        remarks.push(Remark::failure(format!(
            "cannot be sure of the years in {file}: the days jump at line {line}. Give each log as \
             a file of its own"
        )));
    }
    if !log.servers.iter().any(|server| server.has_sshd) {
        remarks.push(Remark::note(format!(
            "{file} has no line of sshd, so it proves nothing"
        )));
    }
    (log.strange.is_some() || log.jump.is_some(), remarks)
}

fn today() -> Date {
    utc_day(Timestamp::now())
}

/// The day on which a file was last changed.
fn changed(file: &File) -> Date {
    let time = file.metadata().and_then(|metadata| metadata.modified());
    let time = time.ok().and_then(|time| Timestamp::try_from(time).ok());
    time.map_or_else(today, utc_day)
}

/// Reads a log that was last changed on this day. A packed one holds the day of
/// the file that was packed.
fn read_log(source: impl Read, changed: Date) -> io::Result<log::Log> {
    let (lines, packed) = log::unpack(source)?;
    let packed = packed.and_then(|second| Timestamp::from_second(second.into()).ok());
    let packed = packed.map(utc_day);
    log::read(lines, packed.map_or(changed, |packed| packed.min(changed)))
}
