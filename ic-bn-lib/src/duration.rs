//! Parser for human-friendly durations such as `1h 30min` or `250ms`.
//!
//! This is a port of `src/duration.rs` from humantime 2.4.0
//! (<https://github.com/chronotope/humantime>), reduced to [`parse_duration`]
//! and its error type. humantime is unmaintained (RUSTSEC-2026-0542), so the
//! parser lives here instead of in a dependency. It accepts and rejects exactly
//! the same inputs as `humantime::parse_duration` 2.4.0 and returns the same
//! durations and the same errors (variants, fields, `Debug` output and
//! `Display` messages), except for the overflow fix listed below.
//!
//! Copyright (c) 2016 The humantime Developers
//!
//! The original code is licensed under MIT OR Apache-2.0 and is used here under
//! the Apache License, Version 2.0 (<http://www.apache.org/licenses/LICENSE-2.0>),
//! like the rest of this crate. (humantime's LICENSE-MIT also names the copyright
//! holders of code derived from http date and musl libc; that code belongs to
//! humantime's timestamp parser and is not included here.)
//!
//! Changes compared to upstream:
//!
//! - Only `parse_duration` and what it needs are kept. `format_duration`,
//!   `FormattedDuration` and their helpers are dropped, as is everything outside
//!   of `src/duration.rs` (timestamps, wrapper types).
//! - `Error` (exported by humantime as `DurationError`) is renamed to
//!   [`ParseDurationError`], is `#[non_exhaustive]` and also derives `Eq`. Its
//!   variants, fields, `Debug` output and `Display` messages are unchanged.
//! - Includes the overflow fix of upstream commit ed7cc7dc, which is not part of
//!   any humantime release: `add_current` also carries the nanoseconds when they
//!   add up to exactly one second (`>=` instead of `>`). Inputs such as
//!   `18446744073709551615s 1000ms` therefore return
//!   [`ParseDurationError::NumberOverflow`] instead of panicking in
//!   `Duration::new`. This is the only change in behavior.
//! - Only non-panicking operations are used: the unit is sliced with
//!   `str::get`, the `Duration` is assembled with checked arithmetic, and digits
//!   and fractions are converted with `char::to_digit`, `checked_rem` and
//!   `checked_div`. None of these can actually fail (only the `Duration`
//!   construction could, before the fix above), so results are unchanged.
//! - Doc comments are expanded, and corrected where they were inaccurate.

use std::{
    error::Error as StdError,
    fmt,
    str::{Chars, FromStr},
    time::Duration,
};

/// Error parsing a human-friendly duration, returned by [`parse_duration`].
///
/// All offsets are byte offsets into the parsed string. They are identical to
/// the ones reported by humantime, quirks included: an offset can also point
/// at whitespace or at a `.` before the offending character, or at the end of
/// the string.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseDurationError {
    /// Invalid character during parsing.
    ///
    /// More specifically, only ASCII digits and letters, `µ` (U+00B5),
    /// whitespace and a decimal `.` within a number are allowed.
    ///
    /// The field is a byte offset of the character in the string.
    InvalidCharacter(usize),
    /// Non-numeric value where a number is expected.
    ///
    /// This usually means that either a time unit is broken into words,
    /// e.g. `m sec` instead of `msec`, or just the number is omitted,
    /// for example `2 hours min` instead of `2 hours 1 min`.
    ///
    /// The field is a byte offset of the erroneous character in the string.
    NumberExpected(usize),
    /// Unit in the number is not one of the allowed units.
    ///
    /// See the documentation of [`parse_duration`] for the list of supported
    /// time units. An empty `unit` means that the number has no unit at all.
    ///
    /// `start` and `end` (exclusive) delimit the slice of the original
    /// string containing the erroneous unit.
    UnknownUnit {
        /// Start of the invalid unit inside the original string
        start: usize,
        /// End of the invalid unit inside the original string
        end: usize,
        /// The unit verbatim
        unit: String,
        /// A number associated with the unit
        value: u64,
    },
    /// The numeric value exceeds the limits of this parser.
    ///
    /// This can mean two things:
    /// - The value is too large to be useful.
    ///   For instance, the maximum duration written with a subsecond unit is about 584 years.
    /// - The attempted precision is not supported.
    ///   For instance, a duration of `0.5ns` is not supported,
    ///   because durations below one nanosecond cannot be represented.
    NumberOverflow,
    /// The value was an empty string (or consists only of whitespace).
    Empty,
}

impl StdError for ParseDurationError {}

impl fmt::Display for ParseDurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCharacter(offset) => write!(f, "invalid character at {offset}"),
            Self::NumberExpected(offset) => write!(f, "expected number at {offset}"),
            Self::UnknownUnit { unit, value, .. } if unit.is_empty() => {
                write!(f, "time unit needed, for example {value}sec or {value}ms")
            }
            Self::UnknownUnit { unit, .. } => {
                write!(
                    f,
                    "unknown time unit {unit:?}, \
                    supported units: ns, us/µs, ms, sec, min, hours, days, \
                    weeks, months, years (and few variations)"
                )
            }
            Self::NumberOverflow => f.write_str(
                "number is too large or cannot be represented without a lack of precision \
                (values below 1ns are not supported)",
            ),
            Self::Empty => f.write_str("value was empty"),
        }
    }
}

/// Arithmetic that reports overflow (and inexact division) as
/// [`ParseDurationError::NumberOverflow`] instead of panicking or wrapping.
trait OverflowOp: Sized {
    fn mul(self, other: Self) -> Result<Self, ParseDurationError>;
    fn add(self, other: Self) -> Result<Self, ParseDurationError>;
    /// Exact division: fails if there is a remainder.
    fn div(self, other: Self) -> Result<Self, ParseDurationError>;
}

impl OverflowOp for u64 {
    fn mul(self, other: Self) -> Result<Self, ParseDurationError> {
        self.checked_mul(other)
            .ok_or(ParseDurationError::NumberOverflow)
    }
    fn add(self, other: Self) -> Result<Self, ParseDurationError> {
        self.checked_add(other)
            .ok_or(ParseDurationError::NumberOverflow)
    }
    fn div(self, other: Self) -> Result<Self, ParseDurationError> {
        match self.checked_rem(other) {
            Some(0) => self
                .checked_div(other)
                .ok_or(ParseDurationError::NumberOverflow),
            _ => Err(ParseDurationError::NumberOverflow),
        }
    }
}

/// Value of an ASCII decimal digit. Only called for `'0'..='9'`.
fn digit(c: char) -> u64 {
    c.to_digit(10).map_or(0, u64::from)
}

#[derive(Debug, Clone, Copy)]
struct Fraction {
    numerator: u64,
    denominator: u64,
}

struct Parser<'a> {
    iter: Chars<'a>,
    src: &'a str,
}

impl Parser<'_> {
    fn parse(mut self) -> Result<Duration, ParseDurationError> {
        let mut n = self.parse_first_char()?.ok_or(ParseDurationError::Empty)?; // integer part
        let mut out = Duration::ZERO;
        'outer: loop {
            let mut frac = None; // fractional part
            let mut off = self.off();
            while let Some(c) = self.iter.next() {
                match c {
                    '0'..='9' => {
                        n = n
                            .checked_mul(10)
                            .and_then(|x| x.checked_add(digit(c)))
                            .ok_or(ParseDurationError::NumberOverflow)?;
                    }
                    c if c.is_whitespace() => {}
                    'a'..='z' | 'A'..='Z' | 'µ' => {
                        break;
                    }
                    '.' => {
                        // decimal separator, the fractional part begins now
                        frac = Some(self.parse_fractional_part(&mut off)?);
                        break;
                    }
                    _ => {
                        return Err(ParseDurationError::InvalidCharacter(off));
                    }
                }
                off = self.off();
            }
            let start = off;
            let mut off = self.off();
            while let Some(c) = self.iter.next() {
                match c {
                    '0'..='9' => {
                        self.parse_unit(n, frac, start, off, &mut out)?;
                        n = digit(c);
                        continue 'outer;
                    }
                    c if c.is_whitespace() => break,
                    'a'..='z' | 'A'..='Z' | 'µ' => {}
                    _ => {
                        return Err(ParseDurationError::InvalidCharacter(off));
                    }
                }
                off = self.off();
            }

            self.parse_unit(n, frac, start, off, &mut out)?;
            n = match self.parse_first_char()? {
                Some(n) => n,
                None => return Ok(out),
            };
        }
    }

    fn parse_first_char(&mut self) -> Result<Option<u64>, ParseDurationError> {
        let off = self.off();
        for c in self.iter.by_ref() {
            match c {
                '0'..='9' => {
                    return Ok(Some(digit(c)));
                }
                c if c.is_whitespace() => continue,
                _ => {
                    return Err(ParseDurationError::NumberExpected(off));
                }
            }
        }
        Ok(None)
    }

    fn parse_fractional_part(&mut self, off: &mut usize) -> Result<Fraction, ParseDurationError> {
        let mut numerator = 0u64;
        let mut denominator = 1u64;
        let mut zeros = true;
        while let Some(c) = self.iter.next() {
            match c {
                '0' => {
                    denominator = denominator
                        .checked_mul(10)
                        .ok_or(ParseDurationError::NumberOverflow)?;
                    if !zeros {
                        numerator = numerator
                            .checked_mul(10)
                            .ok_or(ParseDurationError::NumberOverflow)?;
                    }
                }
                '1'..='9' => {
                    zeros = false;
                    denominator = denominator
                        .checked_mul(10)
                        .ok_or(ParseDurationError::NumberOverflow)?;
                    numerator = numerator
                        .checked_mul(10)
                        .and_then(|x| x.checked_add(digit(c)))
                        .ok_or(ParseDurationError::NumberOverflow)?;
                }
                c if c.is_whitespace() => {}
                'a'..='z' | 'A'..='Z' | 'µ' => {
                    break;
                }
                _ => {
                    return Err(ParseDurationError::InvalidCharacter(*off));
                }
            };
            // update the offset used by the parsing loop
            *off = self.off();
        }
        if denominator == 1 {
            // no digits were given after the separator, e.g. "1."
            return Err(ParseDurationError::InvalidCharacter(*off));
        }
        Ok(Fraction {
            numerator,
            denominator,
        })
    }

    /// Byte offset of the next character of `src`.
    fn off(&self) -> usize {
        // `iter.as_str()` is the unparsed suffix of `src`, so this never saturates
        self.src.len().saturating_sub(self.iter.as_str().len())
    }

    fn parse_unit(
        &self,
        n: u64,
        frac: Option<Fraction>,
        start: usize,
        end: usize,
        out: &mut Duration,
    ) -> Result<(), ParseDurationError> {
        // `start` and `end` come from `off()`, so they are char boundaries with
        // `start <= end` and `get` always succeeds
        let unit_str = self.src.get(start..end).unwrap_or_default();
        let Ok(unit) = Unit::from_str(unit_str) else {
            return Err(ParseDurationError::UnknownUnit {
                start,
                end,
                unit: unit_str.to_owned(),
                value: n,
            });
        };

        // add the integer part
        let (sec, nsec) = match unit {
            Unit::Nanosecond => (0u64, n),
            Unit::Microsecond => (0u64, n.mul(1000)?),
            Unit::Millisecond => (0u64, n.mul(1_000_000)?),
            Unit::Second => (n, 0),
            Unit::Minute => (n.mul(60)?, 0),
            Unit::Hour => (n.mul(3600)?, 0),
            Unit::Day => (n.mul(86400)?, 0),
            Unit::Week => (n.mul(86400 * 7)?, 0),
            Unit::Month => (n.mul(2_630_016)?, 0), // 30.44d
            Unit::Year => (n.mul(31_557_600)?, 0), // 365.25d
        };
        add_current(sec, nsec, out)?;

        // add the fractional part
        if let Some(Fraction {
            numerator: n,
            denominator: d,
        }) = frac
        {
            let (sec, nsec) = match unit {
                Unit::Nanosecond => return Err(ParseDurationError::NumberOverflow),
                Unit::Microsecond => (0, n.mul(1000)?.div(d)?),
                Unit::Millisecond => (0, n.mul(1_000_000)?.div(d)?),
                Unit::Second => (0, n.mul(1_000_000_000)?.div(d)?),
                Unit::Minute => (0, n.mul(60_000_000_000)?.div(d)?),
                Unit::Hour => (n.mul(3600)?.div(d)?, 0),
                Unit::Day => (n.mul(86400)?.div(d)?, 0),
                Unit::Week => (n.mul(86400 * 7)?.div(d)?, 0),
                Unit::Month => (n.mul(2_630_016)?.div(d)?, 0), // 30.44d
                Unit::Year => (n.mul(31_557_600)?.div(d)?, 0), // 365.25d
            };
            add_current(sec, nsec, out)?;
        }

        Ok(())
    }
}

fn add_current(mut sec: u64, nsec: u64, out: &mut Duration) -> Result<(), ParseDurationError> {
    let mut nsec = u64::from(out.subsec_nanos()).add(nsec)?;
    // humantime 2.4.0 uses `>` here, so exactly one second is not carried and
    // its `Duration::new(sec, 1_000_000_000)` panics if `sec` is `u64::MAX`
    // (fixed upstream in ed7cc7dc).
    if nsec >= 1_000_000_000 {
        sec = sec.add(nsec / 1_000_000_000)?;
        nsec %= 1_000_000_000;
    }
    sec = out.as_secs().add(sec)?;
    // `nsec < 1_000_000_000`, so this is `Duration::new(sec, nsec)` without
    // the (unreachable) panic on overflow.
    *out = Duration::from_secs(sec)
        .checked_add(Duration::from_nanos(nsec))
        .ok_or(ParseDurationError::NumberOverflow)?;
    Ok(())
}

enum Unit {
    Nanosecond,
    Microsecond,
    Millisecond,
    Second,
    Minute,
    Hour,
    Day,
    Week,
    Month,
    Year,
}

impl FromStr for Unit {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "nanos" | "nsec" | "ns" => Ok(Self::Nanosecond),
            "usec" | "us" | "µs" => Ok(Self::Microsecond),
            "millis" | "msec" | "ms" => Ok(Self::Millisecond),
            "seconds" | "second" | "secs" | "sec" | "s" => Ok(Self::Second),
            "minutes" | "minute" | "min" | "mins" | "m" => Ok(Self::Minute),
            "hours" | "hour" | "hr" | "hrs" | "h" => Ok(Self::Hour),
            "days" | "day" | "d" => Ok(Self::Day),
            "weeks" | "week" | "wk" | "wks" | "w" => Ok(Self::Week),
            "months" | "month" | "M" => Ok(Self::Month),
            "years" | "year" | "yr" | "yrs" | "y" => Ok(Self::Year),
            _ => Err(()),
        }
    }
}

/// Parses a human-friendly duration such as `1hour 12min 5s`.
///
/// The input is a sequence of time spans, each a number followed by a unit,
/// and the result is their sum. Spans can be separated by whitespace or
/// written back to back (`1h30m`), and can come in any order and repeat
/// (`30m 1h`, `1s 1s`). Supported units (case-sensitive):
///
/// * `nsec`, `ns`, `nanos` -- nanoseconds
/// * `usec`, `us`, `µs` (U+00B5 MICRO SIGN) -- microseconds
/// * `msec`, `ms`, `millis` -- milliseconds
/// * `seconds`, `second`, `secs`, `sec`, `s`
/// * `minutes`, `minute`, `mins`, `min`, `m`
/// * `hours`, `hour`, `hrs`, `hr`, `h`
/// * `days`, `day`, `d`
/// * `weeks`, `week`, `wks`, `wk`, `w`
/// * `months`, `month`, `M` -- defined as 30.44 days (2 630 016 seconds)
/// * `years`, `year`, `yrs`, `yr`, `y` -- defined as 365.25 days (31 557 600 seconds)
///
/// Numbers are unsigned decimal integers, optionally with a fractional part
/// (`1.5h`, `0.25s`) that needs digits on both sides of the `.`. The fraction
/// must amount to a whole number of nanoseconds for units up to minutes, and
/// to a whole number of seconds for hours and longer units. `ns` takes no
/// fraction at all (not even `1.0ns`), and fractions with many digits can be
/// rejected even when exact (`0.50000000000s`) because they are computed with
/// 64-bit integers.
///
/// Whitespace (any Unicode whitespace) is ignored around spans, between a
/// number and its unit, and even within numbers (`1 0s` is ten seconds), but
/// not within units.
///
/// Every number needs a unit; the only exception is the exact string `0`.
///
/// # Errors
///
/// Returns a [`ParseDurationError`] if the input is empty or whitespace-only,
/// contains a character that is not allowed, lacks a number or a unit, uses an
/// unknown unit, or if a number or the total is too large (the maximum is
/// [`Duration::MAX`]) or more precise than one nanosecond.
///
/// # Examples
///
/// ```text
/// "2h 37min"          -> 9420s
/// "32ms"              -> 32ms
/// "4.2s"              -> 4.2s
/// "1h30m", "30m 1h"   -> 5400s
/// "1.5d"              -> 129600s
/// "1M"                -> 2630016s
/// "1y"                -> 31557600s
/// "0", "0s"           -> 0s
/// "5"                 -> error: time unit needed, for example 5sec or 5ms
/// "1.5ns"             -> error: number is too large or cannot be represented ...
/// ```
pub fn parse_duration(s: &str) -> Result<Duration, ParseDurationError> {
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    Parser {
        iter: s.chars(),
        src: s,
    }
    .parse()
}

#[cfg(test)]
mod test {
    use std::time::Duration;

    use super::{ParseDurationError, parse_duration};
    use ParseDurationError::{Empty, InvalidCharacter, NumberExpected, NumberOverflow};

    /// The end of the message for an unknown unit.
    const SUPPORTED_UNITS: &str = "supported units: ns, us/µs, ms, sec, min, hours, days, \
        weeks, months, years (and few variations)";

    fn unknown(start: usize, end: usize, unit: &str, value: u64) -> ParseDurationError {
        ParseDurationError::UnknownUnit {
            start,
            end,
            unit: unit.to_owned(),
            value,
        }
    }

    /// Asserts that every input parses to `Duration::new(secs, nanos)`.
    #[track_caller]
    fn check_ok(cases: &[(&str, u64, u32)]) {
        for &(input, secs, nanos) in cases {
            assert_eq!(
                parse_duration(input),
                Ok(Duration::new(secs, nanos)),
                "input: {input:?}"
            );
        }
    }

    /// Asserts that every input fails with exactly the given error.
    #[track_caller]
    fn check_err(cases: &[(&str, ParseDurationError)]) {
        for (input, err) in cases {
            assert_eq!(parse_duration(input), Err(err.clone()), "input: {input:?}");
        }
    }

    #[test]
    fn units_and_aliases() {
        check_ok(&[
            // nanoseconds
            ("33ns", 0, 33),
            ("17nsec", 0, 17),
            ("17nanos", 0, 17),
            // microseconds
            ("78us", 0, 78_000),
            ("3usec", 0, 3_000),
            ("163µs", 0, 163_000),
            ("163\u{b5}s", 0, 163_000),
            // milliseconds
            ("6ms", 0, 6_000_000),
            ("31msec", 0, 31_000_000),
            ("31millis", 0, 31_000_000),
            // seconds
            ("3000s", 3000, 0),
            ("300sec", 300, 0),
            ("300secs", 300, 0),
            ("1second", 1, 0),
            ("50seconds", 50, 0),
            // minutes
            ("100m", 6000, 0),
            ("12min", 720, 0),
            ("12mins", 720, 0),
            ("1minute", 60, 0),
            ("7minutes", 420, 0),
            // hours
            ("2h", 7200, 0),
            ("7hr", 25_200, 0),
            ("7hrs", 25_200, 0),
            ("1hour", 3600, 0),
            ("24hours", 86_400, 0),
            // days
            ("1d", 86_400, 0),
            ("1day", 86_400, 0),
            ("2days", 172_800, 0),
            ("365d", 31_536_000, 0),
            // weeks
            ("52w", 31_449_600, 0),
            ("100wk", 60_480_000, 0),
            ("104wks", 62_899_200, 0),
            ("1week", 604_800, 0),
            ("7weeks", 4_233_600, 0),
            // months
            ("1M", 2_630_016, 0),
            ("1month", 2_630_016, 0),
            ("3months", 7_890_048, 0),
            ("12M", 31_560_192, 0),
            // years
            ("17y", 536_479_200, 0),
            ("10yr", 315_576_000, 0),
            ("15yrs", 473_364_000, 0),
            ("1year", 31_557_600, 0),
            ("7years", 220_903_200, 0),
        ]);
    }

    #[test]
    fn month_is_30_44_days_and_year_is_365_25_days() {
        check_ok(&[
            ("1M", 2_630_016, 0),
            ("30.44d", 2_630_016, 0),
            ("1y", 31_557_600, 0),
            ("365.25d", 31_557_600, 0),
        ]);
        // so twelve months are a bit more than a year
        assert_eq!(parse_duration("12M"), Ok(Duration::from_secs(31_560_192)));
        // units are case-sensitive: `m` is minutes, `M` is months
        assert_eq!(parse_duration("1m"), Ok(Duration::from_secs(60)));
    }

    #[test]
    fn compound_unordered_and_repeated_spans() {
        check_ok(&[
            ("1h30m", 5400, 0),
            ("1h 30m", 5400, 0),
            ("30m 1h", 5400, 0),
            ("30m1h", 5400, 0),
            ("1s 1s", 2, 0),
            ("1s1s1s", 3, 0),
            ("2h 37min", 9420, 0),
            ("2h 15m", 8100, 0),
            ("1hour 12min 5s", 4325, 0),
            ("20 min 17 nsec ", 1200, 17),
            ("1d2h3m4s5ms6us7ns", 93_784, 5_006_007),
            ("1y1M1w1d1h1m1s", 34_882_477, 0),
            ("1ns 1us 1ms 1s", 1, 1_001_001),
            ("500ms 500ms", 1, 0),
            ("999999999ns 1ns", 1, 0),
            ("1000ms 1000000us", 2, 0),
            ("7.120us 3ns", 0, 7123),
            ("7.123us 4ns", 0, 7127),
            ("1.234s 789ns", 1, 234_000_789),
            ("1.234s 0.789us", 1, 234_000_789),
            ("1.234567s 0.789us", 1, 234_567_789),
            ("1.234s 1.345ms 1.678us 1ns", 1, 235_346_679),
            ("1.234s 0.345ms 0.678us 0ns", 1, 234_345_678),
            ("1.234s0.345ms0.678us0ns", 1, 234_345_678),
        ]);
    }

    #[test]
    fn whitespace() {
        check_ok(&[
            // leading and trailing, including Unicode whitespace
            (" 1s", 1, 0),
            ("1s ", 1, 0),
            ("  1s  ", 1, 0),
            ("\t1s\n", 1, 0),
            ("\r\n1s\r\n", 1, 0),
            ("\u{a0}1s\u{3000}", 1, 0),
            ("\u{2028}1h\u{85}30m\u{2000}", 5400, 0),
            // between number and unit
            ("1 h", 3600, 0),
            ("1\th", 3600, 0),
            ("1 h 2 m", 3720, 0),
            ("1\u{3000}s", 1, 0),
            // within numbers, including fractions
            ("1 0s", 10, 0),
            ("1 0 0 ms", 0, 100_000_000),
            ("1. 5s", 1, 500_000_000),
            ("1 . 5 s", 1, 500_000_000),
            ("1.5 s", 1, 500_000_000),
        ]);
        check_err(&[
            // not within units: `m` is a unit on its own, then a number is expected
            ("1m s", NumberExpected(3)),
            ("1 m s", NumberExpected(4)),
            // ZERO WIDTH SPACE and BOM are not whitespace
            ("\u{200b}1s", NumberExpected(0)),
            ("1\u{200b}s", InvalidCharacter(1)),
            ("1s\u{feff}", InvalidCharacter(2)),
        ]);
    }

    #[test]
    fn bare_zero_only_as_exactly_zero() {
        check_ok(&[
            ("0", 0, 0),
            ("0s", 0, 0),
            ("0 s", 0, 0),
            ("00s", 0, 0),
            ("0ns", 0, 0),
            ("0y", 0, 0),
            ("0.0s", 0, 0),
        ]);
        check_err(&[
            (" 0", unknown(2, 2, "", 0)),
            ("0 ", unknown(2, 2, "", 0)),
            ("00", unknown(2, 2, "", 0)),
            ("0.0", unknown(3, 3, "", 0)),
            ("1s 0", unknown(4, 4, "", 0)),
            ("5", unknown(1, 1, "", 5)),
        ]);
    }

    #[test]
    fn fractions_of_nanoseconds_always_overflow() {
        check_err(&[
            ("1.0ns", NumberOverflow),
            ("0.0ns", NumberOverflow),
            ("17.5nsec", NumberOverflow),
            ("5.1nanos", NumberOverflow),
            ("0.0005ns", NumberOverflow),
        ]);
    }

    #[test]
    fn fractions_up_to_minutes_must_be_whole_nanoseconds() {
        check_ok(&[
            // microseconds
            ("3.1us", 0, 3100),
            ("3.1usec", 0, 3100),
            ("3.01µs", 0, 3010),
            ("3.001us", 0, 3001),
            ("0.001us", 0, 1),
            ("0.0010us", 0, 1),
            // milliseconds
            ("31.1ms", 0, 31_100_000),
            ("31.1msec", 0, 31_100_000),
            ("31.1millis", 0, 31_100_000),
            ("31.000001ms", 0, 31_000_001),
            // seconds
            ("0.2s", 0, 200_000_000),
            ("1.2s", 1, 200_000_000),
            ("4.2s", 4, 200_000_000),
            ("300.0sec", 300, 0),
            ("1.000000002s", 1, 2),
            ("1.123456789s", 1, 123_456_789),
            // ten fraction digits still fit (5_000_000_000 * 10^9 < u64::MAX)
            ("0.5000000000s", 0, 500_000_000),
            // nineteen digits is the longest fraction (denominator 10^19)
            ("1.0000000000000000000s", 1, 0),
            // minutes are computed in nanoseconds as well
            ("1.5m", 90, 0),
            ("12.1min", 726, 0),
            ("1.5minutes", 90, 0),
            ("1.123456789m", 67, 407_407_340),
            ("0.000000001m", 0, 60),
            ("0.0000000001m", 0, 6),
            ("0.00000000005m", 0, 3),
        ]);
        check_err(&[
            ("3.0001us", NumberOverflow),
            ("0.123456us", NumberOverflow),
            ("31.0000001ms", NumberOverflow),
            ("1.0000000002s", NumberOverflow),
            ("0.0000000002s", NumberOverflow),
            ("0.000123456789s", NumberOverflow),
            // numerator * 10^9 overflows u64
            ("0.50000000000s", NumberOverflow),
            // twenty digits: the denominator overflows u64
            ("1.00000000000000000000s", NumberOverflow),
            ("0.00000000001m", NumberOverflow),
            ("1.1234567891m", NumberOverflow),
        ]);
    }

    #[test]
    fn fractions_of_hours_and_longer_must_be_whole_seconds() {
        check_ok(&[
            ("0.5h", 1800, 0),
            ("2.5h", 9000, 0),
            ("2.0hrs", 7200, 0),
            ("0.0025h", 9, 0),
            ("1.5d", 129_600, 0),
            ("1.5days", 129_600, 0),
            ("0.5w", 302_400, 0),
            ("0.1wk", 60_480, 0),
            ("0.5M", 1_315_008, 0),
            ("0.5y", 15_778_800, 0),
            ("0.01y", 315_576, 0),
        ]);
        check_err(&[
            ("0.0001h", NumberOverflow),
            ("0.00000005d", NumberOverflow),
            ("0.1M", NumberOverflow),
            ("0.001y", NumberOverflow),
        ]);
    }

    #[test]
    fn invalid_character_offsets() {
        check_err(&[
            ("1~", InvalidCharacter(1)),
            ("1 ~", InvalidCharacter(2)),
            ("1s~", InvalidCharacter(2)),
            ("1s,2m", InvalidCharacter(2)),
            ("1-2s", InvalidCharacter(1)),
            ("1_000s", InvalidCharacter(1)),
            // `å` is not an ASCII letter
            ("1Nå", InvalidCharacter(2)),
            // MICRO SIGN takes two bytes
            ("1µ~", InvalidCharacter(3)),
            // GREEK SMALL LETTER MU is not MICRO SIGN
            ("1\u{3bc}s", InvalidCharacter(1)),
            ("1.5~", InvalidCharacter(3)),
            ("1.5.5s", InvalidCharacter(3)),
            // a `.` that is not followed by digits
            ("1.", InvalidCharacter(1)),
            ("1.s", InvalidCharacter(1)),
            ("1..s", InvalidCharacter(1)),
            ("1.~", InvalidCharacter(1)),
            ("1. s", InvalidCharacter(3)),
            ("1. ", InvalidCharacter(3)),
        ]);
    }

    #[test]
    fn number_expected_offsets() {
        check_err(&[
            ("\0", NumberExpected(0)),
            ("s", NumberExpected(0)),
            (".", NumberExpected(0)),
            (".1s", NumberExpected(0)),
            ("-1s", NumberExpected(0)),
            ("+1s", NumberExpected(0)),
            // leading whitespace is not skipped in the offset ...
            ("  s", NumberExpected(0)),
            ("1s s", NumberExpected(3)),
            // ... and neither is whitespace after the first separating character
            ("1s  s", NumberExpected(3)),
            ("2 hours min", NumberExpected(8)),
            ("1h .5m", NumberExpected(3)),
            // IDEOGRAPHIC SPACE takes three bytes
            ("1s\u{3000}x", NumberExpected(5)),
        ]);
    }

    #[test]
    fn unknown_unit_fields() {
        check_err(&[
            ("10nights", unknown(2, 8, "nights", 10)),
            ("1 0x", unknown(3, 4, "x", 10)),
            // only the integer part is reported
            ("1.5x", unknown(3, 4, "x", 1)),
            ("1h 2x", unknown(4, 5, "x", 2)),
            // units are case-sensitive
            ("5 S", unknown(2, 3, "S", 5)),
            ("1Sec", unknown(1, 4, "Sec", 1)),
            ("1MS", unknown(1, 3, "MS", 1)),
            ("1µ", unknown(1, 3, "µ", 1)),
            ("1e3s", unknown(1, 2, "e", 1)),
            (
                "222nsec221nanosmsec7s5msec572s",
                unknown(10, 19, "nanosmsec", 221),
            ),
            // no unit at all
            ("123", unknown(3, 3, "", 123)),
            ("1.5", unknown(3, 3, "", 1)),
            ("1  ", unknown(3, 3, "", 1)),
            ("10 months 1", unknown(11, 11, "", 1)),
            ("1hr2", unknown(4, 4, "", 2)),
            ("18446744073709551615", unknown(20, 20, "", u64::MAX)),
        ]);
    }

    #[test]
    fn empty_and_whitespace_only() {
        check_err(&[
            ("", Empty),
            (" ", Empty),
            ("\r", Empty),
            ("\t \n", Empty),
            ("\u{a0}\u{3000}\u{2029}", Empty),
        ]);
    }

    #[test]
    fn number_overflow() {
        check_err(&[
            // the number does not fit u64
            ("18446744073709551616s", NumberOverflow),
            ("100000000000000000000s", NumberOverflow),
            ("99999999999999999999999ns", NumberOverflow),
            // number * unit does not fit u64 nanoseconds (sub-second units)
            ("100000000000000000000ns", NumberOverflow),
            ("100000000000000000us", NumberOverflow),
            ("18446744073709552us", NumberOverflow),
            ("100000000000000ms", NumberOverflow),
            ("18446744073710ms", NumberOverflow),
            // number * unit does not fit u64 seconds
            ("10000000000000000000m", NumberOverflow),
            ("307445734561825861m", NumberOverflow),
            ("1000000000000000000h", NumberOverflow),
            ("5124095576030432h", NumberOverflow),
            ("100000000000000000d", NumberOverflow),
            ("213503982334602d", NumberOverflow),
            ("10000000000000000w", NumberOverflow),
            ("30500568904944w", NumberOverflow),
            ("1000000000000000M", NumberOverflow),
            ("7013928460401M", NumberOverflow),
            ("10000000000000y", NumberOverflow),
            ("584542046091y", NumberOverflow),
            // the sum does not fit
            ("18446744073709551615s 1s", NumberOverflow),
            ("9223372036854775808s 9223372036854775808s", NumberOverflow),
            ("18446744073709551615s 1000000001ns", NumberOverflow),
            ("1000ms 18446744073709551615s", NumberOverflow),
            ("0.5s 0.5s 18446744073709551615s", NumberOverflow),
        ]);
        check_ok(&[
            ("18446744073709551615ns", 18_446_744_073, 709_551_615),
            ("18446744073709551us", 18_446_744_073, 709_551_000),
            ("18446744073709ms", 18_446_744_073, 709_000_000),
            ("18446744073709551615s", u64::MAX, 0),
            ("307445734561825860m", 18_446_744_073_709_551_600, 0),
            ("5124095576030431h", 18_446_744_073_709_551_600, 0),
            ("213503982334601d", 18_446_744_073_709_526_400, 0),
            ("30500568904943w", 18_446_744_073_709_526_400, 0),
            ("7013928460400M", 18_446_744_073_707_366_400, 0),
            ("584542046090y", 18_446_744_073_689_784_000, 0),
        ]);
    }

    #[test]
    fn largest_duration_is_reachable() {
        check_ok(&[
            ("18446744073709551615s 999999999ns", u64::MAX, 999_999_999),
            ("18446744073709551615.999999999s", u64::MAX, 999_999_999),
            ("999999999ns 18446744073709551615s", u64::MAX, 999_999_999),
            ("18446744073709551614s 1999999999ns", u64::MAX, 999_999_999),
            ("18446744073709551614s 1000000000ns", u64::MAX, 0),
            ("18446744073709551614s 1s", u64::MAX, 0),
            ("18446744073709551614.5s 0.5s", u64::MAX, 0),
        ]);
        assert_eq!(
            parse_duration("18446744073709551615s 999999999ns"),
            Ok(Duration::MAX)
        );
    }

    #[test]
    fn carry_into_maximum_seconds_is_an_error_not_a_panic() {
        // humantime 2.4.0 panics in `Duration::new` for all of these (fixed
        // upstream in ed7cc7dc): the nanoseconds add up to exactly one second
        // while the seconds are already at `u64::MAX`
        check_err(&[
            ("18446744073709551615s1000ms", NumberOverflow),
            ("18446744073709551615s 999999999ns 1ns", NumberOverflow),
            ("18446744073709551615s 1000000000ns", NumberOverflow),
            ("18446744073709551615s 1000000us", NumberOverflow),
            ("18446744073709551615s 0.5s 0.5s", NumberOverflow),
            ("18446744073709551615.5s 500ms", NumberOverflow),
            ("18446744073709551615.999999999s 1ns", NumberOverflow),
        ]);
    }

    #[test]
    fn display_messages() {
        assert_eq!(InvalidCharacter(1).to_string(), "invalid character at 1");
        assert_eq!(NumberExpected(0).to_string(), "expected number at 0");
        assert_eq!(
            unknown(3, 3, "", 123).to_string(),
            "time unit needed, for example 123sec or 123ms"
        );
        assert_eq!(
            unknown(2, 8, "nights", 10).to_string(),
            "unknown time unit \"nights\", supported units: ns, us/µs, ms, sec, min, hours, \
            days, weeks, months, years (and few variations)"
        );
        assert_eq!(
            NumberOverflow.to_string(),
            "number is too large or cannot be represented without a lack of precision \
            (values below 1ns are not supported)"
        );
        assert_eq!(Empty.to_string(), "value was empty");

        // the same messages as produced by the parser
        let message = |input: &str| parse_duration(input).unwrap_err().to_string();
        assert_eq!(message("1~"), "invalid character at 1");
        assert_eq!(message("1Nå"), "invalid character at 2");
        assert_eq!(message("\0"), "expected number at 0");
        assert_eq!(
            message("123"),
            "time unit needed, for example 123sec or 123ms"
        );
        assert_eq!(
            message("10 months 1"),
            "time unit needed, for example 1sec or 1ms"
        );
        assert_eq!(
            message("10nights"),
            format!("unknown time unit \"nights\", {SUPPORTED_UNITS}")
        );
        assert_eq!(
            message("222nsec221nanosmsec7s5msec572s"),
            format!("unknown time unit \"nanosmsec\", {SUPPORTED_UNITS}")
        );
        assert_eq!(
            message("1µ"),
            format!("unknown time unit \"µ\", {SUPPORTED_UNITS}")
        );
        assert_eq!(message("1.5ns"), NumberOverflow.to_string());
        assert_eq!(message("\r"), "value was empty");
    }

    #[test]
    fn debug_output_matches_humantime() {
        // same variant and field names as humantime's `Error`
        assert_eq!(format!("{:?}", InvalidCharacter(1)), "InvalidCharacter(1)");
        assert_eq!(format!("{:?}", NumberExpected(0)), "NumberExpected(0)");
        assert_eq!(
            format!("{:?}", unknown(2, 8, "nights", 10)),
            "UnknownUnit { start: 2, end: 8, unit: \"nights\", value: 10 }"
        );
        assert_eq!(format!("{NumberOverflow:?}"), "NumberOverflow");
        assert_eq!(format!("{Empty:?}"), "Empty");
    }

    #[test]
    fn error_is_send_sync_static() {
        fn assert_error<E: std::error::Error + Send + Sync + 'static>(_: &E) {}
        assert_error(&Empty);
        let err: Box<dyn std::error::Error + Send + Sync> = Box::new(NumberOverflow);
        assert!(err.source().is_none());
    }

    /// Checks that the offsets in `err` are char boundaries of `input`, and
    /// that an unknown unit is the reported slice of the input.
    #[track_caller]
    fn check_offsets(input: &str, err: &ParseDurationError) {
        match err {
            InvalidCharacter(off) | NumberExpected(off) => {
                assert!(
                    input.is_char_boundary(*off),
                    "input: {input:?}, error: {err:?}"
                );
            }
            ParseDurationError::UnknownUnit {
                start, end, unit, ..
            } => {
                assert_eq!(
                    input.get(*start..*end),
                    Some(unit.as_str()),
                    "input: {input:?}"
                );
            }
            NumberOverflow | Empty => {}
        }
    }

    #[test]
    fn short_inputs_do_not_panic() {
        // all strings of up to 4 characters, also after prefixes that put the
        // total at u64::MAX seconds (this test runs with overflow checks in
        // debug builds)
        const ALPHABET: [char; 16] = [
            '0', '1', '9', '.', ' ', 's', 'm', 'h', 'n', 'M', 'y', 'µ', 'x', '\t', '~', '\u{3000}',
        ];
        let mut count = 0usize;
        for prefix in [
            "",
            "18446744073709551615s ",
            "18446744073709551615.999999999s",
        ] {
            let mut indices = Vec::new();
            loop {
                let input: String = prefix
                    .chars()
                    .chain(indices.iter().map(|&i| ALPHABET[i]))
                    .collect();
                if let Err(err) = parse_duration(&input) {
                    check_offsets(&input, &err);
                }
                count += 1;
                // next combination, shortest strings first
                let mut pos = 0;
                loop {
                    if pos == indices.len() {
                        indices.push(0);
                        break;
                    }
                    indices[pos] += 1;
                    if indices[pos] < ALPHABET.len() {
                        break;
                    }
                    indices[pos] = 0;
                    pos += 1;
                }
                if indices.len() > 4 {
                    break;
                }
            }
        }
        assert_eq!(
            count,
            3 * (1 + 16 + 16 * 16 + 16 * 16 * 16 + 16 * 16 * 16 * 16)
        );
    }
}
