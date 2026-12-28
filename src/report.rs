//! Writes the report as text for people or as JSON for programs.

use std::io::{self, Write};

use crate::audit::{Access, Coverage, Days, Key, Named, Report, Silence};
use crate::text::{clean, count, json as escape, name};

const GAP: &str = "  ";
const INDENT: &str = "  ";
/// How many stretches without a line are written out.
const MOST_GAPS: usize = 10;

/// Which columns say something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Columns {
    Keys,
    /// With the accounts, because files of a server were given.
    KeysAndAccounts,
}

pub fn json(out: &mut impl Write, report: &Report) -> io::Result<()> {
    let document = serde_json::to_string_pretty(report)?;
    writeln!(out, "{}", escape(&document))
}

pub fn text(out: &mut impl Write, report: &Report, columns: Columns) -> io::Result<()> {
    let mut tables = Vec::new();
    if !report.keys.is_empty() {
        let mut table = Table::new(&["KEY", "TYPE", "PASSPHRASE", "LAST USED", "OPENS"]);
        for key in &report.keys {
            let start = [
                name(key.path.as_deref().unwrap_or_default()),
                name_of_kind(key),
                passphrase(key).to_owned(),
            ];
            rows(&mut table, &start, key, columns, !report.logs.is_empty());
        }
        tables.push(table);
    }
    if !report.elsewhere.is_empty() {
        let mut table = Table::new(&["KEY NOT HERE", "TYPE", "LAST USED", "OPENS"]);
        for key in &report.elsewhere {
            let start = [
                key.fingerprint.clone().unwrap_or_default(),
                name_of_kind(key),
            ];
            rows(&mut table, &start, key, columns, !report.logs.is_empty());
        }
        tables.push(table);
    }
    if !report.missing.is_empty() {
        let mut table = Table::new(&["MISSING KEY", "NAMED IN", "FOR"]);
        for missing in &report.missing {
            let place = format!("{} line {}", name(&missing.file), missing.line);
            table.row([name(&missing.key), place, clean(&missing.hosts)]);
        }
        tables.push(table);
    }
    if !report.logs.is_empty() {
        tables.push(logs(&report.logs));
    }
    for (index, table) in tables.iter().enumerate() {
        if index > 0 {
            writeln!(out)?;
        }
        table.write(out)?;
    }
    Ok(())
}

fn name_of_kind(key: &Key) -> String {
    clean(&key.title)
}

fn passphrase(key: &Key) -> &'static str {
    match key.passphrase {
        Some(true) => "yes",
        Some(false) => "no",
        None => "no private key",
    }
}

/// One row for each account, with the key in the first, and what else there is
/// to say below.
fn rows<const N: usize>(
    table: &mut Table,
    start: &[String; N],
    key: &Key,
    columns: Columns,
    has_logs: bool,
) {
    let mut start = start.to_vec();
    if columns == Columns::KeysAndAccounts {
        let nothing = [no_proof(key, has_logs), "nothing seen".to_owned()];
        let accounts = key
            .accounts
            .iter()
            .map(|access| [last_used(access), opens(access)]);
        let accounts: Vec<_> = if key.accounts.is_empty() {
            vec![nothing]
        } else {
            accounts.collect()
        };
        for account in accounts {
            let row = start.iter().cloned().chain(account);
            table.row(row);
            start.iter_mut().for_each(String::clear);
        }
    } else {
        table.row(start);
    }
    details(table, key);
}

fn details(table: &mut Table, key: &Key) {
    for finding in &key.findings {
        let label = if finding.weak { "weak" } else { "note" };
        table.detail(format!("{label}: {}", clean(&finding.text)));
    }
    if key.path.is_none() && !key.comment.is_empty() {
        table.detail(format!("comment: {}", clean(&key.comment)));
    }
    for certificate in &key.certificates {
        let names: Vec<_> = certificate
            .principals
            .iter()
            .map(|user| name(user))
            .collect();
        let names = if names.is_empty() {
            "nobody".to_owned()
        } else {
            names.join(", ")
        };
        let until = certificate
            .until
            .as_deref()
            .map(|day| format!(", until {day}"));
        let id = name(&certificate.id);
        table.detail(format!(
            "certificate: {id} for {names}{}",
            until.unwrap_or_default()
        ));
    }
    if !key.config.is_empty() {
        let mut hosts: Vec<_> = key.config.iter().map(hosts).collect();
        hosts.dedup();
        table.detail(format!("config: {}", hosts.join(", ")));
    }
    let mut told = Vec::new();
    for access in &key.accounts {
        let others = access.other_logins.as_ref();
        let account = account(access);
        if let Some(others) = others.filter(|others| others.is_later && !told.contains(&account)) {
            table.detail(format!(
                "note: {} to {} without the name of a key, the last on {}",
                count(others.count, "login"),
                account,
                others.last
            ));
            told.push(account);
        }
    }
}

fn hosts(named: &Named) -> String {
    clean(&named.hosts)
}

fn account(access: &Access) -> String {
    format!("{}@{}", name(&access.user), name(&access.host))
}

/// The logs of several servers can have no day in common.
fn no_proof(key: &Key, has_logs: bool) -> String {
    match key.no_proof {
        _ if key.fingerprint.is_none() => "unknown".to_owned(),
        None if has_logs => "unclear".to_owned(),
        silence => without(silence),
    }
}

fn without(silence: Option<Silence>) -> String {
    let Some(silence) = silence else {
        return "no log".to_owned();
    };
    let Days { first, last } = silence.days;
    let what = if silence.certain {
        "no proof"
    } else {
        "unclear"
    };
    let logged = portion(silence.logged_days, silence.days);
    if silence.logged_days < silence.days.count() {
        format!("{what} on {logged} days, {first} to {last}")
    } else {
        format!("{what} {first} to {last}")
    }
}

/// `6 of 12`, or only the number when it is all of them.
fn portion(logged: usize, days: Days) -> String {
    match days.count() {
        all if all == logged => all.to_string(),
        all => format!("{logged} of {all}"),
    }
}

fn last_used(access: &Access) -> String {
    match &access.last_used {
        Some(proof) => {
            let day = proof.time.split('T').next().unwrap_or_default();
            format!("{day}, {} line {}", name(&proof.log), proof.line)
        }
        None => without(access.no_proof),
    }
}

fn opens(access: &Access) -> String {
    let mut text = account(access);
    if access.is_authority {
        text.push_str(", for the keys it certifies");
    }
    if access.by_certificate {
        text.push_str(", by certificate");
    }
    if access.listed == Some(false) {
        text.push_str(", not in its file");
    }
    if !access.limits.is_empty() {
        text.push_str(", limited by ");
        text.push_str(&access.limits.join(" "));
    }
    if !access.allows.is_empty() {
        text.push_str(", allows ");
        text.push_str(&access.allows.join(" "));
    }
    if let Some(reason) = &access.refused {
        text.push_str(", refused: ");
        text.push_str(reason);
    }
    if let Some(reason) = &access.unclear {
        text.push_str(", unclear: ");
        text.push_str(reason);
    }
    if let Some(until) = &access.until {
        text.push_str(", until ");
        text.push_str(until);
    }
    text
}

fn logs(logs: &[Coverage]) -> Table {
    let mut table = Table::new(&[
        "LOG OF",
        "FROM",
        "TO",
        "DAYS",
        "LOGINS WITH A KEY",
        "OTHER LOGINS",
    ]);
    for log in logs {
        table.row([
            name(&log.host),
            log.days.first.to_string(),
            log.days.last.to_string(),
            portion(log.logged_days, log.days),
            log.logins.to_string(),
            log.other_logins.to_string(),
        ]);
        if !log.silent.is_empty() {
            table.detail(format!("no line: {}", silent(&log.silent)));
        }
        if log.year_guessed {
            table.detail(
                "note: the log has no years, so they are guessed from the date of the file"
                    .to_owned(),
            );
        }
    }
    table
}

fn silent(gaps: &[Days]) -> String {
    let shown = gaps.iter().take(MOST_GAPS).map(|gap| {
        if gap.first == gap.last {
            gap.first.to_string()
        } else {
            format!("{} to {}", gap.first, gap.last)
        }
    });
    let mut text = shown.collect::<Vec<_>>().join(", ");
    if gaps.len() > MOST_GAPS {
        let more = gaps.len() - MOST_GAPS;
        text = format!("{text} and {more} more times, which --json has");
    }
    text
}

enum Line {
    Row(Vec<String>),
    Detail(String),
}

struct Table {
    lines: Vec<Line>,
}

impl Table {
    fn new(head: &[&str]) -> Self {
        Self {
            lines: vec![Line::Row(head.iter().map(ToString::to_string).collect())],
        }
    }

    fn row(&mut self, cells: impl IntoIterator<Item = String>) {
        self.lines.push(Line::Row(cells.into_iter().collect()));
    }

    fn detail(&mut self, text: String) {
        self.lines.push(Line::Detail(text));
    }

    /// Writes the columns that a row fills, each as wide as its widest cell.
    fn write(&self, out: &mut impl Write) -> io::Result<()> {
        let rows = || {
            self.lines.iter().filter_map(|line| match line {
                Line::Row(cells) => Some(cells),
                Line::Detail(_) => None,
            })
        };
        let columns = rows().skip(1).map(Vec::len).max().unwrap_or_default();
        let width = |column: usize| {
            rows()
                .filter_map(|row| Some(row.get(column)?.chars().count()))
                .max()
                .unwrap_or(0)
        };
        let widths: Vec<_> = (0..columns).map(width).collect();
        for line in &self.lines {
            let text = match line {
                Line::Detail(text) => format!("{INDENT}{text}"),
                Line::Row(cells) => {
                    let cells = cells.iter().zip(&widths);
                    let cells: Vec<_> = cells
                        .map(|(cell, width)| format!("{cell:width$}"))
                        .collect();
                    cells.join(GAP)
                }
            };
            writeln!(out, "{}", clean(text.trim_end()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_that_deceives_leaves_a_table() {
        let mut table = Table::new(&["KEY"]);
        table.row(["a\u{1b}[0m".to_owned()]);
        table.detail("b\nc".to_owned());
        let mut out = Vec::new();
        table.write(&mut out).unwrap();
        assert_eq!(out, b"KEY\na\\u{1b}[0m\n  b\\u{a}c\n");
    }
}
