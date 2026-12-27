//! Times as programs write them in logs. The old form has no year.

use std::fmt;

use jiff::civil::{Date, DateTime, Time, date};
use jiff::tz::Offset;
use jiff::{SignedDuration, Span, Timestamp, ToSpan};

const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];
/// The furthest apart that two clocks can be by their time zones.
const ZONES: i64 = 1;

/// A moment as the server wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub local: DateTime,
    /// Minutes east of Greenwich, when the log tells.
    pub offset: Option<i16>,
}

impl Stamp {
    /// Orders moments of several servers. One without a zone counts as UTC.
    pub fn universal(self) -> DateTime {
        let offset = SignedDuration::from_mins(self.offset.unwrap_or(0).into());
        self.local.saturating_sub(offset)
    }
}

impl fmt::Display for Stamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.local)?;
        match self.offset {
            None => Ok(()),
            Some(0) => write!(formatter, "Z"),
            Some(offset) => {
                let sign = if offset < 0 { '-' } else { '+' };
                let minutes = offset.unsigned_abs();
                write!(formatter, "{sign}{:02}:{:02}", minutes / 60, minutes % 60)
            }
        }
    }
}

/// The time at the start of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    Full(Stamp),
    WithoutYear { month: i8, day: i8, time: Time },
}

impl Written {
    /// The place in its year.
    pub fn in_year(self) -> (i8, i8, Time) {
        match self {
            Self::Full(Stamp { local, .. }) => (local.month(), local.day(), local.time()),
            Self::WithoutYear { month, day, time } => (month, day, time),
        }
    }
}

fn number(text: &[u8]) -> Option<i16> {
    let is_number = !text.is_empty() && text.iter().all(u8::is_ascii_digit);
    is_number.then(|| {
        text.iter()
            .fold(0, |sum, digit| sum * 10 + i16::from(digit - b'0'))
    })
}

fn small(text: &[u8]) -> Option<i8> {
    number(text).and_then(|number| i8::try_from(number).ok())
}

/// `18:46:41`.
fn clock(text: &[u8]) -> Option<Time> {
    let [h1, h2, b':', m1, m2, b':', s1, s2] = *text else {
        return None;
    };
    // A leap second is the last second of its minute here.
    let second = small(&[s1, s2])?;
    let second = if second == 60 { 59 } else { second };
    Time::new(small(&[h1, h2])?, small(&[m1, m2])?, second, 0).ok()
}

/// Reads the time at the start of a line and gives what follows.
pub fn parse(line: &[u8]) -> Option<(Written, &[u8])> {
    if line.first()?.is_ascii_digit() {
        full(line)
    } else {
        without_year(line)
    }
}

fn without_year(line: &[u8]) -> Option<(Written, &[u8])> {
    let (head, rest) = line.split_at_checked(15)?;
    let month = MONTHS.iter().position(|month| head.starts_with(*month))?;
    let month = i8::try_from(month + 1).ok()?;
    let day = small(head[4..6].trim_ascii_start())?;
    let time = clock(&head[7..])?;
    let is_day = head[3] == b' ' && head[6] == b' ' && Date::new(2024, month, day).is_ok();
    is_day.then_some((Written::WithoutYear { month, day, time }, rest))
}

fn full(line: &[u8]) -> Option<(Written, &[u8])> {
    let (head, mut rest) = line.split_at_checked(19)?;
    if head[4] != b'-' || head[7] != b'-' || !matches!(head[10], b'T' | b' ') {
        return None;
    }
    let day = Date::new(
        number(&head[..4])?,
        small(&head[5..7])?,
        small(&head[8..10])?,
    )
    .ok()?;
    let local = day.to_datetime(clock(&head[11..])?);
    if let [b'.' | b',', fraction @ ..] = rest {
        let digits = fraction
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        rest = &fraction[digits..];
    }
    let end = rest
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(rest.len());
    let (zone, rest) = rest.split_at(end);
    let offset = match zone {
        b"" => None,
        b"Z" => Some(0),
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] | [sign @ (b'+' | b'-'), h1, h2, m1, m2] => {
            let minutes = number(&[*h1, *h2])? * 60 + number(&[*m1, *m2])?;
            Some(if *sign == b'-' { -minutes } else { minutes })
        }
        _ => return None,
    };
    Some((Written::Full(Stamp { local, offset }), rest))
}

/// The place of a day in a year without February 29, which counts as March 1.
pub fn place(month: i8, day: i8) -> i16 {
    const BEFORE: [i16; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let index = usize::try_from(month - 1).unwrap_or(0).min(11);
    BEFORE[index] + i16::from(day)
}

/// The latest year in which this day is not after `limit`.
pub fn year(month: i8, day: i8, limit: Date) -> i16 {
    let limit = limit.saturating_add(ZONES.days());
    let is_before = |year: &i16| Date::new(*year, month, day).is_ok_and(|day| day <= limit);
    // February 29 can be eight years back.
    (0..=8)
        .map(|back| limit.year().saturating_sub(back))
        .find(is_before)
        .unwrap_or(limit.year())
}

/// A day in a year that may not have it: February 29 becomes 28.
pub fn day_of(year: i16, month: i8, day: i8) -> Date {
    Date::new(year, month, day)
        .or_else(|_| Date::new(year, month, 28))
        .unwrap_or(date(1970, 1, 1))
}

pub fn utc_day(time: Timestamp) -> Date {
    Offset::UTC.to_datetime(time).date()
}

/// Days without a line in between.
pub fn gaps<'a>(days: impl Iterator<Item = &'a Date>) -> Vec<(Date, Date)> {
    let mut gaps = Vec::new();
    let mut before: Option<Date> = None;
    let one: Span = 1.day();
    for day in days {
        if let Some(before) = before {
            let missing = (*day - before).get_days() - 1;
            if missing > 0 {
                gaps.push((before.saturating_add(one), day.saturating_sub(one)));
            }
        }
        before = Some(*day);
    }
    gaps
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn shown(line: &str) -> Option<String> {
        Some(match parse(line.as_bytes())?.0 {
            Written::Full(stamp) => stamp.to_string(),
            Written::WithoutYear { month, day, time } => format!("{month} {day} {time}"),
        })
    }

    #[test]
    fn reads_the_forms_of_syslog_and_journalctl() {
        for (line, expected) in [
            (
                "2026-12-27T18:46:41.776788+00:00 web1",
                "2026-12-27T18:46:41Z",
            ),
            ("2026-12-27T18:46:41+0100 web1", "2026-12-27T18:46:41+01:00"),
            (
                "2026-12-27T18:46:41-03:30 web1",
                "2026-12-27T18:46:41-03:30",
            ),
            (
                "2026-12-27 18:46:41.123456+0100 web1",
                "2026-12-27T18:46:41+01:00",
            ),
            ("2026-12-27T18:46:41 web1", "2026-12-27T18:46:41"),
            ("2016-12-31T23:59:60Z web1", "2016-12-31T23:59:59Z"),
            ("Dec 27 18:46:41 web1", "12 27 18:46:41"),
            ("Feb  9 00:00:00 web1", "2 9 00:00:00"),
        ] {
            assert_eq!(shown(line).as_deref(), Some(expected));
        }
    }

    #[test]
    fn refuses_what_is_no_time() {
        for line in [
            "",
            "Accepted publickey for root",
            "2026-13-27T18:46:41Z web1",
            "2026-12-27T18:46:41+1 web1",
            "2026/12/27T18:46:41 web1",
            "Dec 32 18:46:41 web1",
            "Dec 27 25:46:41 web1",
            "-- Boot 1234567890 --",
        ] {
            assert_eq!(shown(line), None, "{line}");
        }
    }

    #[test]
    fn the_year_is_the_last_that_fits() {
        let limit = date(2026, 1, 3);
        assert_eq!(year(1, 3, limit), 2026);
        assert_eq!(year(1, 4, limit), 2026);
        assert_eq!(year(1, 5, limit), 2025);
        assert_eq!(year(12, 31, limit), 2025);
        assert_eq!(year(2, 29, limit), 2024);
        assert_eq!(year(1, 1, date(2025, 12, 31)), 2026);
        assert_eq!(day_of(2025, 2, 29), date(2025, 2, 28));
    }

    #[test]
    fn finds_the_days_that_are_missing() {
        let days = [date(2026, 1, 1), date(2026, 1, 2), date(2026, 1, 4)];
        let expected = vec![(date(2026, 1, 3), date(2026, 1, 3))];
        assert_eq!(gaps(days.iter()), expected);
    }

    #[test]
    fn orders_moments_by_their_zones() {
        let at = |line: &str| match parse(line.as_bytes()).unwrap().0 {
            Written::Full(stamp) => stamp.universal(),
            Written::WithoutYear { .. } => unreachable!(),
        };
        assert!(at("2026-12-27T18:46:41+05:00") < at("2026-12-27T14:46:41Z"));
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_without_a_crash(bytes: Vec<u8>, line in "[0-9A-Z][0-9a-zT: .+-]{0,40}") {
            _ = parse(&bytes);
            _ = parse(line.as_bytes());
        }
    }
}
