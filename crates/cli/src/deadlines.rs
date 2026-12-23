//! `hullmark deadlines`: when the reports under Article 14 of the CRA are due.

use std::fmt::Write as _;

use clap::{Args, ValueEnum};
use hullmark_core::deadlines::{Deadlines, Due, Event, EventType, RunsFrom, Step, parse_time};
use hullmark_core::{Date, Error, OutputFormat, Timestamp};

use crate::error::CliError;
use crate::sbom::emit;
use crate::settings::Settings;

#[derive(Debug, Args)]
pub struct DeadlinesArgs {
    /// What happened: an actively exploited vulnerability or a severe incident
    #[arg(long = "type", value_enum, value_name = "TYPE")]
    event: TypeArg,

    /// When you became aware, with a UTC offset: 2027-01-08T17:40+01:00
    #[arg(long, value_name = "TIME")]
    aware: String,

    /// When a corrective or mitigating measure became available; starts the 14
    /// days (vulnerability only)
    #[arg(long, value_name = "TIME")]
    measure_available: Option<String>,

    /// When you submitted the 72-hour notification; starts the month (incident
    /// only)
    #[arg(long, value_name = "TIME")]
    notified: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TypeArg {
    Vulnerability,
    Incident,
}

/// Calculates the deadlines and prints them. The clock is not read.
pub fn run(args: &DeadlinesArgs, settings: &Settings) -> Result<(), CliError> {
    let aware = parse_time("--aware", &args.aware)?;
    let optional = |name, value: &Option<String>| {
        (value.as_deref())
            .map(|text| parse_time(name, text))
            .transpose()
    };
    let measure_available = optional("--measure-available", &args.measure_available)?;
    let notified = optional("--notified", &args.notified)?;
    let wrong_type = |value: &str, reason| {
        CliError::Core(Error::InvalidValue {
            what: "option",
            value: value.to_owned(),
            reason,
        })
    };
    let event = match args.event {
        TypeArg::Vulnerability if notified.is_some() => {
            return Err(wrong_type(
                "--notified",
                "it is for --type incident; for a vulnerability, the final report is counted from --measure-available",
            ));
        }
        TypeArg::Incident if measure_available.is_some() => {
            return Err(wrong_type(
                "--measure-available",
                "it is for --type vulnerability; for an incident, the final report is counted from --notified",
            ));
        }
        TypeArg::Vulnerability => Event::Vulnerability { measure_available },
        TypeArg::Incident => Event::Incident { notified },
    };
    let deadlines = Deadlines::new(aware, event)?;
    let out = match settings.format {
        OutputFormat::Json => deadlines.to_json(),
        OutputFormat::Markdown => markdown(&deadlines),
        // SARIF is rejected before the command runs.
        OutputFormat::Table | OutputFormat::Sarif => table(&deadlines),
    };
    emit(out.as_bytes())
}

/// `Sat 2027-01-09`.
fn day(date: Date) -> String {
    format!("{} {date}", &date.weekday()[..3])
}

/// `Sat 2027-01-09 17:40`. Seconds are dropped, so the time shown is never
/// later than the exact one.
fn minute(time: Timestamp) -> String {
    format!("{} {}", day(time.date()), &time.time_of_day()[..5])
}

/// `+01:00`, or `UTC` for a zero offset.
fn offset(time: Timestamp) -> String {
    if time.is_utc() {
        "UTC".to_owned()
    } else {
        time.offset()
    }
}

fn title(d: &Deadlines) -> &'static str {
    match d.event_type {
        EventType::Vulnerability => "Reporting deadlines for an actively exploited vulnerability",
        EventType::Incident => "Reporting deadlines for a severe incident",
    }
}

/// The times the user entered, as label and value, with seconds unless they
/// are zero.
fn inputs(d: &Deadlines) -> Vec<(&'static str, String)> {
    [
        ("Aware", Some(d.aware)),
        ("Measure available", d.measure_available),
        ("Notification submitted", d.notified),
    ]
    .into_iter()
    .filter_map(|(label, moment)| {
        let time = moment?.local;
        let clock = time.time_of_day();
        let clock = clock.strip_suffix(":00").unwrap_or(&clock);
        let value = format!("{} {clock} {}", day(time.date()), offset(time));
        Some((label, value))
    })
    .collect()
}

/// The option that gives the event a period runs from.
fn option(runs_from: RunsFrom) -> &'static str {
    match runs_from {
        RunsFrom::Aware => "--aware",
        RunsFrom::MeasureAvailable => "--measure-available",
        RunsFrom::Notified => "--notified",
    }
}

/// The header and one row per deadline. UTC comes first: after a clock
/// change, a local clock no longer shows the entered offset. The local
/// column is left out if the entered time is in UTC.
fn rows(d: &Deadlines) -> Vec<Vec<String>> {
    let local = d.aware.local;
    let header = [
        "Report".to_owned(),
        "No later than (UTC)".to_owned(),
        format!("No later than ({})", offset(local)),
        "Article".to_owned(),
    ];
    let reports = d.deadlines.iter().map(|deadline| {
        let (due, due_local) = match deadline.due {
            Due::Time(time) => (minute(time.utc), minute(time.local)),
            Due::Date { date, .. } => (format!("{} (date)", day(date)), "see note".to_owned()),
            Due::StartNotGiven => (
                format!("needs {}", option(deadline.runs_from)),
                String::new(),
            ),
        };
        let report = match deadline.step {
            Step::EarlyWarning => "Early warning (24 h)".to_owned(),
            Step::Notification => "Notification (72 h)".to_owned(),
            Step::FinalReport => format!("Final report ({})", deadline.limit),
        };
        let article = deadline.reference.trim_start_matches("Article ");
        [report, due, due_local, article.to_owned()]
    });
    std::iter::once(header)
        .chain(reports)
        .map(|row| {
            let mut row = Vec::from(row);
            if local.is_utc() {
                row.remove(2);
            }
            row
        })
        .collect()
}

/// What the final report is counted from, if that time was not given.
fn missing_start(d: &Deadlines) -> Option<String> {
    let deadline = d.deadlines.iter().find(|x| x.due == Due::StartNotGiven)?;
    let event = match deadline.runs_from {
        RunsFrom::Notified => "you submit the 72-hour notification",
        _ => "a corrective or mitigating measure is available",
    };
    Some(format!(
        "Final report: {} after {event}; add {} to get the date.",
        deadline.limit,
        option(deadline.runs_from)
    ))
}

/// The deadlines as plain text. It holds only fixed text and parsed times,
/// so nothing needs escaping.
fn table(d: &Deadlines) -> String {
    let mut out = format!("{}\n\n", title(d));
    let inputs = inputs(d);
    let width = inputs.iter().map(|(label, _)| label.len()).max();
    let width = width.unwrap_or(0) + 3;
    for (label, value) in inputs {
        let _ = writeln!(out, "{:<width$}{value}", format!("{label}:"));
    }
    out.push('\n');
    for warning in &d.warnings {
        let _ = writeln!(out, "Warning: {warning}\n");
    }
    let rows = rows(d);
    // Where each column starts. A cell may run into an empty one after it.
    let mut starts = vec![0];
    for column in 0..rows[0].len() {
        let cells = rows.iter().filter(|row| {
            let next = row.get(column + 1);
            next.is_none_or(|cell| !cell.is_empty())
        });
        let width = cells.map(|row| row[column].len()).max().unwrap_or(0);
        starts.push(starts[column] + width + 2);
    }
    for row in &rows {
        let mut line = String::new();
        for (cell, start) in row.iter().zip(&starts) {
            line = format!("{line:<start$}{cell}");
        }
        let _ = writeln!(out, "{line}");
    }
    out.push('\n');
    if let Some(line) = missing_start(d) {
        let _ = writeln!(out, "{line}");
    }
    for note in &d.notes {
        let _ = writeln!(out, "Note: {note}");
    }
    let _ = writeln!(
        out,
        "\n{}\nRegulation (EU) 2024/2847: {}",
        d.disclaimer, d.regulation
    );
    out
}

/// The deadlines as Markdown, from the same fixed text and parsed times.
fn markdown(d: &Deadlines) -> String {
    let mut out = format!("## {}\n\n", title(d));
    for (label, value) in inputs(d) {
        let _ = writeln!(out, "- **{label}:** {value}");
    }
    out.push('\n');
    for warning in &d.warnings {
        let _ = writeln!(out, "> **Warning:** {warning}\n");
    }
    for (n, row) in rows(d).iter().enumerate() {
        let _ = writeln!(out, "| {} |", row.join(" | "));
        if n == 0 {
            let _ = writeln!(out, "|{}", "---|".repeat(row.len()));
        }
    }
    out.push('\n');
    for note in missing_start(d).iter().chain(&d.notes) {
        let _ = writeln!(out, "- {note}");
    }
    let _ = writeln!(
        out,
        "\n_{}_\n\n[Regulation (EU) 2024/2847]({})",
        d.disclaimer, d.regulation
    );
    out
}
