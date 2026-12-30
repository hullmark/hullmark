//! Reporting deadlines under Article 14 of Regulation (EU) 2024/2847.
//!
//! The 24-hour and 72-hour limits run from the moment the manufacturer
//! became aware and are exact times. The 14-day and one-month limits run
//! from a later event and are dates. Where we found two readings (part
//! hours, time zone, weekends), the earlier time or date is given.

use serde::Serialize;

use crate::error::{Error, Result};
use crate::text::{snippet, to_json_for_terminal};
use crate::time::{Date, Timestamp};

/// Version of the JSON form of [`Deadlines`]. It changes when fields are
/// removed or change meaning; new fields may be added without a change.
pub const DEADLINES_SCHEMA_VERSION: u32 = 1;

/// The Regulation on EUR-Lex.
pub const REGULATION_URL: &str = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng";

/// The text every rendered result ends with.
pub const DISCLAIMER: &str = "These dates are a planning aid, not legal advice. Do not wait for them: the CRA asks for the early warning and the notification without undue delay. The dates are not moved for weekends or public holidays.";

/// What has to be reported, with the event that starts the final report's
/// period, if it has happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// An actively exploited vulnerability (Article 14(1)).
    Vulnerability {
        /// When a corrective or mitigating measure became available.
        measure_available: Option<Timestamp>,
    },
    /// A severe incident (Article 14(3)).
    Incident {
        /// When the 72-hour notification was submitted.
        notified: Option<Timestamp>,
    },
}

/// The kind of an [`Event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// An actively exploited vulnerability.
    Vulnerability,
    /// A severe incident.
    Incident,
}

/// A moment in UTC and at the offset the user entered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Moment {
    /// In UTC.
    pub utc: Timestamp,
    /// At the entered offset.
    pub local: Timestamp,
}

impl From<Timestamp> for Moment {
    fn from(time: Timestamp) -> Self {
        Self {
            utc: time.to_utc(),
            local: time,
        }
    }
}

/// A report to submit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// The early warning.
    EarlyWarning,
    /// The vulnerability or incident notification.
    Notification,
    /// The final report.
    FinalReport,
}

/// The event a period runs from. In JSON, the name of the field of
/// [`Deadlines`] that holds its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunsFrom {
    /// The manufacturer became aware.
    Aware,
    /// A corrective or mitigating measure is available.
    MeasureAvailable,
    /// The 72-hour notification was submitted.
    Notified,
}

/// The latest time or day for a [`Step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Due {
    /// An exact time.
    Time(Moment),
    /// A day.
    Date {
        /// The last day.
        date: Date,
        /// The day of the event: the earliest of its dates in UTC, at the
        /// offset it was entered with and at the offset of `aware`.
        counted_from: Date,
        /// If `date` is a Saturday or Sunday, the Monday after it: the
        /// period may end then under Regulation 1182/71, Article 3(4).
        possible_extension: Option<Date>,
    },
    /// The event that starts the period has not been given; it may have
    /// happened.
    StartNotGiven,
}

/// The deadline of one [`Step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Deadline {
    /// The report to submit.
    pub step: Step,
    /// The length of the period, such as `24 hours`.
    pub limit: &'static str,
    /// The event the period runs from.
    pub runs_from: RunsFrom,
    /// The provision of the Regulation, such as `Article 14(2)(a)`.
    pub reference: &'static str,
    /// The latest time or day.
    pub due: Due,
}

/// The reporting deadlines for one event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Deadlines {
    /// [`DEADLINES_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The kind of event.
    #[serde(rename = "type")]
    pub event_type: EventType,
    /// When the manufacturer became aware.
    pub aware: Moment,
    /// When a corrective or mitigating measure became available.
    pub measure_available: Option<Moment>,
    /// When the 72-hour notification was submitted.
    pub notified: Option<Moment>,
    /// Early warning, notification and final report, in this order.
    pub deadlines: [Deadline; 3],
    /// Reasons why the dates may not fit the case.
    pub warnings: Vec<String>,
    /// How to read the dates.
    pub notes: Vec<String>,
    /// [`REGULATION_URL`].
    pub regulation: &'static str,
    /// [`DISCLAIMER`].
    pub disclaimer: &'static str,
}

/// Parses a time the user entered: an RFC 3339 date-time with a UTC offset,
/// where the seconds may be left out. `what` names the value in errors.
///
/// # Errors
///
/// [`Error::InvalidValue`] if the offset is missing, the text has another
/// form or names a time that does not exist, the offset is not from -12:00 to
/// +14:00, or the year is not from 2000 to 9998.
pub fn parse_time(what: &'static str, text: &str) -> Result<Timestamp> {
    let parse = |text: &str| {
        let full = match (text.get(..16), text.get(16..)) {
            (Some(minutes), Some(offset)) if offset.starts_with(['Z', 'z', '+', '-']) => {
                format!("{minutes}:00{offset}")
            }
            _ => text.to_owned(),
        };
        Timestamp::parse_rfc3339(&full)
    };
    let invalid = |reason| Error::InvalidValue {
        what,
        value: snippet(text, 80),
        reason,
    };
    let Some(time) = parse(text) else {
        return Err(invalid(if parse(&format!("{text}Z")).is_some() {
            "the UTC offset is missing; add Z for UTC, or your offset at that time, such as +01:00"
        } else {
            "use a date, time and UTC offset, such as 2027-01-08T17:40+01:00 or 2027-01-08T16:40:00Z"
        }));
    };
    // No place uses an offset outside this range. A mistyped one would move
    // the deadlines.
    if !(-12 * 3600..=14 * 3600).contains(&time.offset_seconds()) {
        return Err(invalid("use a UTC offset from -12:00 to +14:00"));
    }
    // Adding a month keeps the year at four digits.
    let years = Date::from_civil(2000, 1, 1)..=Date::from_civil(9998, 12, 31);
    if !years.contains(&time.date()) || !years.contains(&time.to_utc().date()) {
        return Err(invalid("use a year from 2000 to 9998"));
    }
    Ok(time)
}

impl Deadlines {
    /// Calculates the deadlines for an event the manufacturer became aware
    /// of at `aware`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] if the notification was submitted before
    /// `aware`.
    pub fn new(aware: Timestamp, event: Event) -> Result<Self> {
        if let Event::Incident { notified: Some(n) } = event
            && n.unix() < aware.unix()
        {
            return Err(Error::InvalidValue {
                what: "notification time",
                value: n.to_string(),
                reason: "it is earlier than the time you became aware; check both times and their UTC offsets",
            });
        }
        let hours = |step, limit, hours, reference| Deadline {
            step,
            limit,
            runs_from: RunsFrom::Aware,
            reference,
            due: Due::Time(aware.plus_hours(hours).into()),
        };
        let (event_type, references, limit, runs_from, start) = match event {
            Event::Vulnerability { measure_available } => (
                EventType::Vulnerability,
                ["Article 14(2)(a)", "Article 14(2)(b)", "Article 14(2)(c)"],
                "14 days",
                RunsFrom::MeasureAvailable,
                measure_available,
            ),
            Event::Incident { notified } => (
                EventType::Incident,
                ["Article 14(4)(a)", "Article 14(4)(b)", "Article 14(4)(c)"],
                "1 month",
                RunsFrom::Notified,
                notified,
            ),
        };
        let due = start.map_or(Due::StartNotGiven, |start| {
            let counted_from = (start.date())
                .min(start.to_utc().date())
                .min(start.at_offset_of(aware).date());
            let date = match event_type {
                EventType::Vulnerability => counted_from.plus_days(14),
                EventType::Incident => counted_from.plus_one_month(),
            };
            let until_monday = 7 - date.days_since_monday();
            Due::Date {
                date,
                counted_from,
                possible_extension: (until_monday <= 2).then(|| date.plus_days(until_monday)),
            }
        });
        let moment = start.map(Moment::from);
        let (measure_available, notified) = match event_type {
            EventType::Vulnerability => (moment, None),
            EventType::Incident => (None, moment),
        };
        Ok(Self {
            schema_version: DEADLINES_SCHEMA_VERSION,
            event_type,
            aware: aware.into(),
            measure_available,
            notified,
            deadlines: [
                hours(Step::EarlyWarning, "24 hours", 24, references[0]),
                hours(Step::Notification, "72 hours", 72, references[1]),
                Deadline {
                    step: Step::FinalReport,
                    limit,
                    runs_from,
                    reference: references[2],
                    due,
                },
            ],
            warnings: warnings(aware, event),
            notes: notes(aware, event_type, start, due),
            regulation: REGULATION_URL,
            disclaimer: DISCLAIMER,
        })
    }

    /// The deadlines as pretty-printed JSON with a final newline.
    pub fn to_json(&self) -> String {
        to_json_for_terminal(self)
    }
}

fn warnings(aware: Timestamp, event: Event) -> Vec<String> {
    let mut out = Vec::new();
    // Article 71(2). In the EU, the day starts first in Réunion (+04:00).
    let first_in_eu = aware.to_utc().plus_hours(4);
    if aware.date().max(first_in_eu.date()) < Date::from_civil(2026, 9, 11) {
        let guidance = match event {
            Event::Vulnerability { .. } => {
                "Exploitation you were already aware of then does not have to be reported retroactively, says Commission guidance C/2026/6013 (point 217, not binding)."
            }
            Event::Incident { .. } => {
                "The Commission's CRA FAQ (5.3, not binding) says the duty to notify applies if you become aware after the reporting rules started to apply."
            }
        };
        out.push(format!(
            "You became aware before Article 14 applied (11 September 2026, Article 71(2)). {guidance}"
        ));
    }
    if let Event::Vulnerability {
        measure_available: Some(measure),
    } = event
        && measure.unix() < aware.unix()
    {
        out.push("The measure was available before you became aware. The final report date is counted from the measure (Article 14(2)(c)); we found no guidance on this case. Submit as soon as possible and ask your CSIRT.".to_owned());
    }
    if let Event::Incident { notified: Some(n) } = event
        && n.unix() > aware.plus_hours(72).unix()
    {
        out.push("The notification time is more than 72 hours after you became aware (Article 14(4)(b)). Check both times: the final report date is counted from the time you entered (Article 14(4)(c)).".to_owned());
    }
    out
}

fn notes(
    aware: Timestamp,
    event_type: EventType,
    start: Option<Timestamp>,
    due: Due,
) -> Vec<String> {
    let mut out = vec![
        "ENISA's platform may show an earlier or later due date for the notification. The limit in Article 14 is 72 hours after you became aware."
            .to_owned(),
    ];
    if let Some(day) = eu_clock_change(aware).filter(|_| !aware.is_utc()) {
        out.push(format!(
            "Clocks in the EU change on {day}. Local times here keep the offset you entered ({}); after the change, go by the UTC time.",
            aware.offset()
        ));
    }
    if let Due::Date {
        date,
        counted_from,
        possible_extension,
    } = due
    {
        if start.is_some_and(|s| s.date() != counted_from) {
            let event = match event_type {
                EventType::Vulnerability => "measure",
                EventType::Incident => "notification",
            };
            out.push(format!(
                "The final report is counted from {counted_from}, the earliest of the {event}'s dates in UTC and at the offsets you entered."
            ));
        }
        if let Some(monday) = possible_extension {
            out.push(format!(
                "{date} is a {}. The period may run until the end of the next working day (Monday {monday} if it is not a public holiday) under Regulation 1182/71, Article 3(4). That this applies is our reading.",
                date.weekday()
            ));
        }
        out.push(format!(
            "We found no rule on which time zone decides when {date} ends. Aim to submit earlier that day."
        ));
    }
    out
}

/// The day of an EU clock change (01:00 UTC on the last Sunday of March and
/// October, Directive 2000/84/EC) in the 72 hours after `aware`.
fn eu_clock_change(aware: Timestamp) -> Option<Date> {
    let end = aware.plus_hours(72);
    [3, 10].into_iter().find_map(|month| {
        let last = Date::from_civil(aware.to_utc().date().year(), month, 31);
        let sunday = last.plus_days(-((last.days_since_monday() + 1) % 7));
        let change = sunday.midnight_utc().plus_hours(1).unix();
        (aware.unix() < change && change <= end.unix()).then_some(sunday)
    })
}

#[cfg(test)]
mod tests;
