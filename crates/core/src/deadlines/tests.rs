use proptest::prelude::*;

use super::*;

fn time(text: &str) -> Timestamp {
    parse_time("time", text).unwrap()
}

fn vulnerability(aware: &str, measure: Option<&str>) -> Deadlines {
    let measure_available = measure.map(time);
    Deadlines::new(time(aware), Event::Vulnerability { measure_available }).unwrap()
}

fn incident(aware: &str, notified: Option<&str>) -> Deadlines {
    let notified = notified.map(time);
    Deadlines::new(time(aware), Event::Incident { notified }).unwrap()
}

/// `Sat 2027-01-09T16:40:00Z`, `Sat 2027-01-23` or `not given`.
fn show(due: Due) -> String {
    match due {
        Due::Time(t) => format!("{} {}", &t.utc.date().weekday()[..3], t.utc),
        Due::Date { date, .. } => format!("{} {date}", &date.weekday()[..3]),
        Due::StartNotGiven => "not given".to_owned(),
    }
}

fn final_report(d: &Deadlines) -> (String, Option<String>) {
    let due = d.deadlines[2].due;
    let extension = match due {
        Due::Date {
            possible_extension, ..
        } => possible_extension.map(|d| format!("{} {d}", &d.weekday()[..3])),
        _ => None,
    };
    (show(due), extension)
}

#[test]
fn hours_run_through_weekends_holidays_and_clock_changes() {
    for (aware, day, three_days) in [
        (
            "2027-01-08T16:40Z",
            "Sat 2027-01-09T16:40:00Z",
            "Mon 2027-01-11T16:40:00Z",
        ),
        (
            "2026-12-24T18:00Z",
            "Fri 2026-12-25T18:00:00Z",
            "Sun 2026-12-27T18:00:00Z",
        ),
        (
            "2027-03-27T10:30+01:00",
            "Sun 2027-03-28T09:30:00Z",
            "Tue 2027-03-30T09:30:00Z",
        ),
        (
            "2027-10-30T10:30+02:00",
            "Sun 2027-10-31T08:30:00Z",
            "Tue 2027-11-02T08:30:00Z",
        ),
        (
            "2028-02-28T12:00Z",
            "Tue 2028-02-29T12:00:00Z",
            "Thu 2028-03-02T12:00:00Z",
        ),
    ] {
        for d in [vulnerability(aware, None), incident(aware, None)] {
            assert_eq!(show(d.deadlines[0].due), day);
            assert_eq!(show(d.deadlines[1].due), three_days);
            assert_eq!(d.deadlines[2].due, Due::StartNotGiven);
            assert!(d.warnings.is_empty());
        }
    }
}

#[test]
fn local_times_keep_the_entered_offset() {
    let d = vulnerability("2027-10-30T10:30+02:00", None);
    let local = "2027-10-31T10:30:00+02:00";
    assert_eq!(d.deadlines[0].due, Due::Time(time(local).into()));
}

#[test]
fn clock_changes_are_noted_for_local_times() {
    let noted = |aware: &str| {
        let d = vulnerability(aware, None);
        d.notes.iter().any(|n| n.starts_with("Clocks in the EU"))
    };
    assert!(noted("2027-03-27T10:30+01:00"));
    assert!(noted("2027-10-30T10:30+02:00"));
    // Changes at 2027-03-28T01:00Z; the 72 hours end or start there.
    assert!(noted("2027-03-25T02:00+01:00"));
    assert!(!noted("2027-03-25T01:59:59+01:00"));
    assert!(noted("2027-03-28T01:59:59+01:00"));
    assert!(!noted("2027-03-28T02:00+01:00"));
    assert!(!noted("2027-03-27T09:30Z"));
    assert!(!noted("2027-01-08T17:40+01:00"));
}

#[test]
fn fourteen_days_after_the_measure() {
    for (measure, date, extension) in [
        ("2027-03-03T12:00Z", "Wed 2027-03-17", None),
        (
            "2027-01-09T12:00Z",
            "Sat 2027-01-23",
            Some("Mon 2027-01-25"),
        ),
        // A public holiday, which is not considered.
        ("2026-12-11T12:00Z", "Fri 2026-12-25", None),
        // The earlier of the UTC date and the entered date.
        ("2027-01-15T00:30+01:00", "Thu 2027-01-28", None),
        ("2027-01-14T23:30-05:00", "Thu 2027-01-28", None),
    ] {
        let d = vulnerability("2026-12-01T12:00Z", Some(measure));
        let expected = (date.to_owned(), extension.map(str::to_owned));
        assert_eq!(final_report(&d), expected, "{measure}");
        assert!(d.warnings.is_empty());
        let counted_from_utc = d.notes.iter().any(|n| n.contains("counted from"));
        assert_eq!(counted_from_utc, measure == "2027-01-15T00:30+01:00");
    }
}

#[test]
fn the_offset_of_the_awareness_time_counts_too() {
    // The same moment is 14 January at -05:00.
    for measure in ["2027-01-15T02:00Z", "2027-01-14T21:00-05:00"] {
        let d = vulnerability("2027-01-14T10:00-05:00", Some(measure));
        assert_eq!(final_report(&d).0, "Thu 2027-01-28", "{measure}");
        // Only the UTC time was entered with another date.
        let note = d
            .notes
            .iter()
            .any(|n| n.contains("counted from 2027-01-14"));
        assert_eq!(note, measure.ends_with('Z'), "{measure}");
    }
}

#[test]
fn a_month_after_the_notification() {
    for (notified, date, extension) in [
        ("2027-01-11T12:00Z", "Thu 2027-02-11", None),
        (
            "2027-01-31T12:00Z",
            "Sun 2027-02-28",
            Some("Mon 2027-03-01"),
        ),
        ("2028-01-31T12:00Z", "Tue 2028-02-29", None),
        ("2027-03-31T12:00Z", "Fri 2027-04-30", None),
        (
            "2027-02-28T12:00Z",
            "Sun 2027-03-28",
            Some("Mon 2027-03-29"),
        ),
        // The earlier of the UTC date and the entered date.
        (
            "2027-01-31T23:30-05:00",
            "Sun 2027-02-28",
            Some("Mon 2027-03-01"),
        ),
        // Counted from the submission, not from the 72-hour limit.
        ("2027-01-09T12:00Z", "Tue 2027-02-09", None),
        (
            "2026-12-31T12:00Z",
            "Sun 2027-01-31",
            Some("Mon 2027-02-01"),
        ),
    ] {
        let d = incident("2026-12-30T16:40Z", Some(notified));
        let expected = (date.to_owned(), extension.map(str::to_owned));
        assert_eq!(final_report(&d), expected, "{notified}");
    }
}

#[test]
fn a_measure_before_awareness_gives_a_warning() {
    let d = vulnerability("2027-01-20T12:00Z", Some("2027-01-04T12:00Z"));
    assert_eq!(final_report(&d).0, "Mon 2027-01-18");
    assert!(d.warnings[0].starts_with("The measure was available before"));
}

#[test]
fn a_notification_after_72_hours_gives_a_warning() {
    let aware = "2027-01-08T10:00Z";
    for in_time in ["2027-01-11T10:00Z", "2027-01-11T12:00+02:00"] {
        assert!(incident(aware, Some(in_time)).warnings.is_empty());
    }
    for late in ["2027-01-11T10:00:01Z", "2027-03-20T10:00Z"] {
        let d = incident(aware, Some(late));
        assert_eq!(d.warnings.len(), 1, "{late}");
        assert!(d.warnings[0].starts_with("The notification time is more than 72 hours"));
    }
    // The date itself does not change.
    let d = incident(aware, Some("2027-03-20T10:00Z"));
    assert_eq!(final_report(&d).0, "Tue 2027-04-20");
}

#[test]
fn awareness_before_article_14_applied_gives_a_warning() {
    let warning = |d: Deadlines| d.warnings.into_iter().next().unwrap_or_default();
    let early = warning(vulnerability("2026-09-10T19:59:59Z", None));
    assert!(early.contains("does not have to be reported retroactively"));
    let early = warning(incident("2026-09-10T12:00Z", None));
    assert!(early.contains("CRA FAQ (5.3, not binding)"));
    // Already 11 September in Réunion, at the entered offset, or in UTC.
    for aware in [
        "2026-09-10T20:00Z",
        "2026-09-10T22:30Z",
        "2026-09-11T00:30+02:00",
        "2026-09-10T22:00-05:00",
        "2026-09-11T00:30+14:00",
        "2026-09-11T00:00Z",
    ] {
        assert_eq!(warning(vulnerability(aware, None)), "", "{aware}");
    }
}

#[test]
fn a_notification_before_awareness_is_an_error() {
    let aware = time("2027-01-08T17:40+01:00");
    let new = |notified: &str| {
        let notified = Some(time(notified));
        Deadlines::new(aware, Event::Incident { notified })
    };
    assert!(new("2027-01-08T16:40Z").is_ok());
    let err = new("2027-01-08T16:39:59Z").unwrap_err();
    let expected = "earlier than the time you became aware; check both times and their UTC offsets";
    assert!(err.to_string().contains(expected), "{err}");
}

#[test]
fn parses_times_with_or_without_seconds() {
    for (text, expected) in [
        ("2027-01-08T17:40+01:00", "2027-01-08T17:40:00+01:00"),
        ("2027-01-08T17:40:59.999+01:00", "2027-01-08T17:40:59+01:00"),
        ("2027-01-08t16:40z", "2027-01-08T16:40:00Z"),
        ("2027-01-08T16:40-00:00", "2027-01-08T16:40:00Z"),
        ("2027-01-08T16:40-12:00", "2027-01-08T16:40:00-12:00"),
        ("2027-01-08T16:40+14:00", "2027-01-08T16:40:00+14:00"),
        ("2026-12-31T23:59:60Z", "2026-12-31T23:59:59Z"),
        ("9998-12-31T23:59:59Z", "9998-12-31T23:59:59Z"),
    ] {
        assert_eq!(time(text).to_string(), expected);
    }
}

#[test]
fn rejects_other_times_with_a_reason() {
    for (text, reason) in [
        ("2027-01-08T17:40", "offset is missing"),
        ("2027-01-08T17:40:00", "offset is missing"),
        ("2027-01-08", "use a date, time and UTC offset"),
        ("2027-01-08 17:40Z", "use a date, time and UTC offset"),
        ("2027-01-08T17:40.5Z", "use a date, time and UTC offset"),
        ("2027-02-29T17:40Z", "use a date, time and UTC offset"),
        ("2027-01-08T17:40\u{e9}Z", "use a date, time and UTC offset"),
        ("", "use a date, time and UTC offset"),
        ("2027-01-08T17:40-12:01", "offset from -12:00 to +14:00"),
        ("2027-01-08T17:40+14:01", "offset from -12:00 to +14:00"),
        ("9999-12-31T23:59:59-12:00", "from 2000 to 9998"),
        ("9998-12-31T23:59:59-00:01", "from 2000 to 9998"),
        ("0227-01-08T17:40Z", "from 2000 to 9998"),
    ] {
        let err = parse_time("--aware", text).unwrap_err().to_string();
        assert!(err.starts_with("invalid --aware `"), "{err}");
        assert!(err.contains(reason), "{text}: {err}");
    }
}

/// A script can look up the start of a period with the value of `runs_from`.
#[test]
fn runs_from_is_the_name_of_a_field() {
    let aware = "2027-01-08T16:40Z";
    let later = Some("2027-01-09T09:00Z");
    for (d, start) in [
        (vulnerability(aware, later), "measure_available"),
        (incident(aware, later), "notified"),
    ] {
        let json: serde_json::Value = serde_json::from_str(&d.to_json()).unwrap();
        for (i, expected) in ["aware", "aware", start].into_iter().enumerate() {
            let field = json["deadlines"][i]["runs_from"].as_str().unwrap();
            assert_eq!(field, expected);
            assert!(json[field]["utc"].is_string(), "{field}");
        }
    }
}

#[test]
fn json_output() {
    let d = vulnerability("2027-01-08T17:40+01:00", Some("2027-01-09T10:00+01:00"));
    insta::assert_snapshot!("vulnerability", d.to_json());
    insta::assert_snapshot!("incident", incident("2027-01-08T16:40Z", None).to_json());
}

proptest! {
    #[test]
    fn any_text_is_parsed_or_rejected(text in "\\PC{0,40}") {
        let _ = parse_time("time", &text);
    }

    #[test]
    fn valid_times_give_ordered_deadlines(
        (year, month, day) in (2000u32..=9998, 1u32..=12, 1u32..=31),
        (hour, minute, second) in (0u32..24, 0u32..60, 0u32..=60),
        (sign, off_hour, off_minute) in ("[+-]", 0u32..=14, 0u32..60),
    ) {
        let text = format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{sign}{off_hour:02}:{off_minute:02}"
        );
        let Ok(aware) = parse_time("time", &text) else {
            return Ok(());
        };
        for (event, days) in [
            (Event::Vulnerability { measure_available: Some(aware) }, 14..=14),
            (Event::Incident { notified: Some(aware) }, 28..=31),
        ] {
            let d = Deadlines::new(aware, event).unwrap();
            let Due::Time(early) = d.deadlines[0].due else {
                return Err(TestCaseError::fail("not a time"));
            };
            prop_assert_eq!(early.utc.unix() - aware.unix(), 86_400);
            let Due::Date { date, counted_from, possible_extension } = d.deadlines[2].due else {
                return Err(TestCaseError::fail("not a date"));
            };
            let length = (date.midnight_utc().unix() - counted_from.midnight_utc().unix()) / 86_400;
            prop_assert!(days.contains(&length));
            prop_assert_eq!(possible_extension.is_some(), date.weekday().starts_with('S'));
            prop_assert!(possible_extension.is_none_or(|e| e.weekday() == "Monday"));
            // Four-digit years only: the output stays valid RFC 3339.
            prop_assert_eq!(date.to_string().len(), 10);
            prop_assert_eq!(early.local.date().to_string().len(), 10);
        }
    }
}
