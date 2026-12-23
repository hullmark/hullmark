//! Calendar dates and RFC 3339 times, without a time zone database.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Serialize, Serializer};

const DAY: i64 = 86_400;

/// A calendar date (proleptic Gregorian), written as `YYYY-MM-DD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    /// Days since 1970-01-01.
    days: i64,
}

impl Date {
    pub(crate) fn from_civil(year: i64, month: u32, day: u32) -> Self {
        Self {
            days: days_from_civil(year, month, day),
        }
    }

    /// The English name of the day of the week.
    pub fn weekday(self) -> &'static str {
        match self.days_since_monday() {
            0 => "Monday",
            1 => "Tuesday",
            2 => "Wednesday",
            3 => "Thursday",
            4 => "Friday",
            5 => "Saturday",
            _ => "Sunday",
        }
    }

    pub(crate) fn year(self) -> i64 {
        civil_from_days(self.days).0
    }

    pub(crate) fn days_since_monday(self) -> i64 {
        // 1970-01-01 was a Thursday.
        (self.days + 3).rem_euclid(7)
    }

    pub(crate) fn midnight_utc(self) -> Timestamp {
        Timestamp {
            unix: self.days * DAY,
            offset: 0,
        }
    }

    pub(crate) fn plus_days(self, days: i64) -> Self {
        Self {
            days: self.days + days,
        }
    }

    /// The same day of the next month, or its last day if it is shorter.
    pub(crate) fn plus_one_month(self) -> Self {
        let (year, month, day) = civil_from_days(self.days);
        let (year, month) = if month == 12 {
            (year + 1, 1)
        } else {
            (year, month + 1)
        };
        Self::from_civil(year, month, day.min(days_in_month(year, month)))
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day) = civil_from_days(self.days);
        write!(f, "{year:04}-{month:02}-{day:02}")
    }
}

impl Serialize for Date {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// A moment in whole seconds with the UTC offset it was written with. It
/// is displayed in RFC 3339 form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp {
    /// Seconds since the Unix epoch.
    unix: i64,
    /// Seconds east of UTC.
    offset: i64,
}

impl Timestamp {
    /// Parses an RFC 3339 date-time, such as `2027-12-06T00:00:00Z` or
    /// `2027-12-06t10:30:00.5+02:00`. Fractions of a second are dropped,
    /// and a leap second counts as the second before it.
    pub(crate) fn parse_rfc3339(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        let num = |range: std::ops::Range<usize>| -> Option<u32> {
            let digits = b.get(range)?;
            digits
                .iter()
                .all(u8::is_ascii_digit)
                .then(|| digits.iter().fold(0, |n, d| n * 10 + u32::from(d - b'0')))
        };
        let sep = |i: usize, c: u8| b.get(i).is_some_and(|x| x.eq_ignore_ascii_case(&c));
        let (year, month, day) = (i64::from(num(0..4)?), num(5..7)?, num(8..10)?);
        let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
        let shape = sep(4, b'-') && sep(7, b'-') && sep(10, b'T') && sep(13, b':') && sep(16, b':');
        let valid = (1..=12).contains(&month)
            && (1..=days_in_month(year, month)).contains(&day)
            && hour < 24
            && minute < 60
            && second <= 60;
        if !shape || !valid {
            return None;
        }
        let mut rest = &text[19..];
        if let Some(frac) = rest.strip_prefix('.') {
            let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return None;
            }
            rest = &frac[digits..];
        }
        let offset = match rest.as_bytes() {
            [b'Z' | b'z'] => 0,
            [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
                let (h, m) = (num(b.len() - 5..b.len() - 3)?, num(b.len() - 2..b.len())?);
                if h >= 24 || m >= 60 {
                    return None;
                }
                let secs = i64::from(h * 3600 + m * 60);
                if *sign == b'+' { secs } else { -secs }
            }
            _ => return None,
        };
        let time = i64::from(hour * 3600 + minute * 60 + second.min(59));
        Some(Self {
            unix: days_from_civil(year, month, day) * DAY + time - offset,
            offset,
        })
    }

    /// Seconds since the Unix epoch.
    pub(crate) fn unix(self) -> i64 {
        self.unix
    }

    /// The same moment in UTC.
    pub fn to_utc(self) -> Self {
        Self { offset: 0, ..self }
    }

    /// The same moment at the offset of `other`.
    pub(crate) fn at_offset_of(self, other: Self) -> Self {
        Self {
            offset: other.offset,
            ..self
        }
    }

    /// Seconds east of UTC.
    pub(crate) fn offset_seconds(self) -> i64 {
        self.offset
    }

    /// Whether the offset is zero.
    pub fn is_utc(self) -> bool {
        self.offset == 0
    }

    /// The date at this offset.
    pub fn date(self) -> Date {
        Date {
            days: (self.unix + self.offset).div_euclid(DAY),
        }
    }

    /// The time of day at this offset, as `HH:MM:SS`.
    pub fn time_of_day(self) -> String {
        let s = (self.unix + self.offset).rem_euclid(DAY);
        format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    }

    /// The offset as `+01:00`, or `Z` for UTC.
    pub fn offset(self) -> String {
        if self.is_utc() {
            return "Z".to_owned();
        }
        let sign = if self.offset < 0 { '-' } else { '+' };
        let minutes = self.offset.abs() / 60;
        format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60)
    }

    pub(crate) fn plus_hours(self, hours: i64) -> Self {
        Self {
            unix: self.unix + hours * 3600,
            ..self
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}T{}{}", self.date(), self.time_of_day(), self.offset())
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Seconds since the Unix epoch; times before it count as the epoch.
pub(crate) fn unix_seconds(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (H. Hinnant's `days_from_civil`).
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date `(year, month, day)` of a day number from [`days_from_civil`].
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    // Both values are small and positive by construction.
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// The number of days in a month from 1 to 12.
pub(crate) fn days_in_month(year: i64, month: u32) -> u32 {
    let next = if month == 12 {
        days_from_civil(year + 1, 1, 1)
    } else {
        days_from_civil(year, month + 1, 1)
    };
    u32::try_from(next - days_from_civil(year, month, 1)).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 12, 7), 20_794);
        assert_eq!(days_in_month(2028, 2), 29);
        assert_eq!(days_in_month(2100, 2), 28);
        for days in [-1, 0, 59, 365, 10_957, 20_794, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(days_from_civil(2028, 2, 29)), (2028, 2, 29));
    }

    #[test]
    fn weekdays() {
        for (days, name) in [(-1, "Wednesday"), (0, "Thursday"), (4, "Monday")] {
            assert_eq!(Date { days }.weekday(), name);
        }
        assert_eq!(Date::from_civil(2000, 2, 29).weekday(), "Tuesday");
    }

    #[test]
    fn months_are_cut_to_their_last_day() {
        for (from, to) in [
            ((2027, 1, 31), "2027-02-28"),
            ((2028, 1, 31), "2028-02-29"),
            ((2028, 1, 29), "2028-02-29"),
            ((2028, 2, 29), "2028-03-29"),
            ((2027, 3, 31), "2027-04-30"),
            ((2027, 12, 31), "2028-01-31"),
        ] {
            let date = Date::from_civil(from.0, from.1, from.2);
            assert_eq!(date.plus_one_month().to_string(), to);
        }
    }

    #[test]
    fn parses_rfc3339() {
        let parse = |text| Timestamp::parse_rfc3339(text).map(Timestamp::unix);
        let base = days_from_civil(2027, 12, 6) * DAY;
        assert_eq!(parse("2027-12-06T00:00:00Z"), Some(base));
        assert_eq!(parse("2027-12-06t02:00:00.25+02:00"), Some(base));
        assert_eq!(parse("2027-12-05T23:00:00-01:00"), Some(base));
        assert_eq!(parse("2027-12-05T23:59:60Z"), Some(base - 1));
        for bad in [
            "2027-12-06",
            "2027-12-06 00:00:00Z",
            "2027-13-06T00:00:00Z",
            "2027-02-29T00:00:00Z",
            "2027-12-06T24:00:00Z",
            "2027-12-06T00:00:00",
            "2027-12-06T00:00:00.Z",
            "2027-12-06T00:00:00+0200",
            "2027-12-06T00:00:00+25:00",
            "2027-12-06T00:00:00Zjunk",
            "+027-12-06T00:00:00Z",
            "2027-12-06T00:00:00\u{e9}",
            "2027-12-06T00:00:00.5\u{e9}",
            "2027-12-06T00:00:00+\u{e9}:00",
            "2027-12-06T00:00:0\u{e9}Z",
            "",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn timestamps_keep_their_offset() {
        for (text, utc) in [
            ("2027-01-15T00:30:00+01:00", "2027-01-14T23:30:00Z"),
            ("2027-01-14T20:15:09-03:30", "2027-01-14T23:45:09Z"),
            ("1969-12-31T23:59:59-00:30", "1970-01-01T00:29:59Z"),
        ] {
            let time = Timestamp::parse_rfc3339(text).unwrap();
            assert_eq!(time.to_string(), text);
            assert_eq!(time.to_utc().to_string(), utc);
        }
    }
}
