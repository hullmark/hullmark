# `hullmark deadlines`

Calculate when the reports under Article 14 of the EU Cyber Resilience Act (Regulation (EU) 2024/2847) are due, for an actively exploited vulnerability or a severe incident. It is a planning aid, not legal advice.

```text
hullmark deadlines --type vulnerability --aware TIME [--measure-available TIME]
hullmark deadlines --type incident --aware TIME [--notified TIME]
```

| Option | Meaning |
|---|---|
| `--type TYPE` | `vulnerability` (actively exploited, Article 14(1)) or `incident` (severe, Article 14(3)). |
| `--aware TIME` | When you became aware of the active exploitation or the incident. |
| `--measure-available TIME` | For a vulnerability: when a corrective or mitigating measure became available. |
| `--notified TIME` | For an incident: when you submitted the 72-hour notification. |

You decide whether an event has to be reported and when you became aware; the command only counts from the times you enter. The Commission guidance C/2026/6013 (not binding, point 213) describes becoming aware as having a reasonable degree of certainty after an initial assessment. The command sends no requests and does not read the clock, so it does not say whether a date has passed.

## Example

```console
$ hullmark deadlines --type vulnerability --aware 2027-01-08T17:40+01:00 --measure-available 2027-01-09T10:00+01:00
Reporting deadlines for an actively exploited vulnerability

Aware:              Fri 2027-01-08 17:40 +01:00
Measure available:  Sat 2027-01-09 10:00 +01:00

Report                  No later than (UTC)    No later than (+01:00)  Article
Early warning (24 h)    Sat 2027-01-09 16:40   Sat 2027-01-09 17:40    14(2)(a)
Notification (72 h)     Mon 2027-01-11 16:40   Mon 2027-01-11 17:40    14(2)(b)
Final report (14 days)  Sat 2027-01-23 (date)  see note                14(2)(c)

Note: ENISA's platform may show an earlier or later due date for the notification. The limit in Article 14 is 72 hours after you became aware.
Note: 2027-01-23 is a Saturday. The period may run until the end of the next working day (Monday 2027-01-25 if it is not a public holiday) under Regulation 1182/71, Article 3(4). That this applies is our reading.
Note: We found no rule on which time zone decides when 2027-01-23 ends. Aim to submit earlier that day.

These dates are a planning aid, not legal advice. Do not wait for them: the CRA asks for the early warning and the notification without undue delay. The dates are not moved for weekends or public holidays.
Regulation (EU) 2024/2847: https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng
```

Without the time that starts the last period, the table names the missing option:

```console
$ hullmark deadlines --type incident --aware 2027-01-08T16:40Z
Reporting deadlines for a severe incident

Aware:  Fri 2027-01-08 16:40 UTC

Report                  No later than (UTC)   Article
Early warning (24 h)    Sat 2027-01-09 16:40  14(4)(a)
Notification (72 h)     Mon 2027-01-11 16:40  14(4)(b)
Final report (1 month)  needs --notified      14(4)(c)

Final report: 1 month after you submit the 72-hour notification; add --notified to get the date.
Note: ENISA's platform may show an earlier or later due date for the notification. The limit in Article 14 is 72 hours after you became aware.

These dates are a planning aid, not legal advice. Do not wait for them: the CRA asks for the early warning and the notification without undue delay. The dates are not moved for weekends or public holidays.
Regulation (EU) 2024/2847: https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng
```

## Times

- `TIME` is an RFC 3339 date and time with a UTC offset: `2027-01-08T17:40+01:00` or `2027-01-08T16:40:00Z`. Seconds may be left out; fractions of a second are dropped. The year must be from 2000 to 9998.
- A time without an offset is an error (exit code 2), and so is `--notified` earlier than `--aware`. The time zone of your system is never assumed. Offsets go from -12:00 to +14:00.
- Results are shown in UTC and, if `--aware` has another offset, at that offset. The table and Markdown drop seconds; JSON has the exact time.
- The command has no time zone database: after a clock change, your clock shows a different time than the one printed at your offset, so go by the UTC time. If you enter a time that is not in UTC, a note appears when the clocks in the EU change within the 72 hours. Clock changes outside the EU are not noted.
- ENISA's platform uses the time zone from your account settings. Check it before you copy a time into the form. The final report on a vulnerability also asks when the measure became available, so keep that time.

## How the dates are counted

| Report | Vulnerability | Incident |
|---|---|---|
| Early warning | 24 hours after you became aware, Article 14(2)(a) | 24 hours after you became aware, Article 14(4)(a) |
| Notification | 72 hours after you became aware, Article 14(2)(b) | 72 hours after you became aware, Article 14(4)(b) |
| Final report | 14 days after a corrective or mitigating measure is available, Article 14(2)(c) | 1 month after the 72-hour notification was submitted, Article 14(4)(c) |

- **Hours** are counted exactly, also across weekends and clock changes. Regulation 1182/71, Article 3(1), leaves out the hour in which the event happens, so if it applies, the limit ends up to an hour later than shown.
- **Days and months** give a date. The day of the event is not counted. A month ends on the same day of the next month, or on its last day if it is shorter: 31 January gives 28 or 29 February.
- If the event falls on different dates in UTC and at the offsets you entered (for the event and for `--aware`), the earliest date is used. We found no rule on which time zone decides when the last day ends, so aim to submit earlier that day.
- **Weekends and public holidays** do not move any date. If the final report date is a Saturday or Sunday, a note names the following Monday, because Article 3(4) of [Regulation (EEC, Euratom) No 1182/71](https://publications.europa.eu/resource/cellar/9877b04e-d808-11ea-adf7-01aa75ed71a1.0001.02/DOC_1) extends periods in days or months to the end of the next working day. That this applies to Article 14 is our reading: neither the CRA nor the reporting section of the Commission guidance (9.1) refers to it. Public holidays are not checked, also not on weekdays.

A warning appears in three cases:

- You became aware before Article 14 started to apply on 11 September 2026 (Article 71(2)). There is no warning once that day has begun anywhere in the EU or at the offset of `--aware`. The Commission guidance C/2026/6013 (not binding, point 217) says that exploitation you were already aware of before that date does not have to be reported retroactively. It does not mention incidents, but the Commission's [CRA FAQ](https://ec.europa.eu/newsroom/dae/redirection/document/122331) (5.3, not binding), which covers both, says the duty to notify applies if you become aware after the reporting rules started to apply.
- The measure was available before you became aware. We found no guidance on how the 14 days are counted then.
- The incident notification was submitted more than 72 hours after you became aware. A typing error in `--notified` or `--aware` would also move the final report date, so check both times.

## Not covered

- Informing users (Article 14(8)) and intermediate reports requested by a CSIRT (Article 14(6)): the Regulation sets no number of hours or days for them.
- Whether a later report is still needed. The notification and the final report are not required if the information was already provided (Article 14(2) and 14(4)).
- The due dates on ENISA's reporting platform, which can differ from the ones here. For the 72-hour notification, its [FAQ](https://www.enisa.europa.eu/node/19439) ("How are the 72-hour and Final Report counters calculated?", updated 17 November 2026, read on 26 December 2026) describes 48 hours after the early warning was submitted and says this will change. The platform was upgraded to version 1.6 on 15 December 2026; we found no statement on whether that changed the due date. If the dates differ, aim for the earlier one.

See the [CRA FAQ](../cra-faq.md#what-are-the-24-hour-72-hour-and-14-day-notifications) for what each report is about.

## JSON

`--format json` prints an object with `schema_version` 1. The version changes when a field is removed or changes meaning; new fields may be added without a change. The texts in `warnings` and `notes` may change at any time; do not parse them.

The object has `type`, the entered times (`aware`, `measure_available`, `notified`; `null` if not given), `deadlines`, `warnings`, `notes`, `regulation` (a URL) and `disclaimer`. Each entry of `deadlines` looks like this:

```json
{
  "step": "early_warning",
  "limit": "24 hours",
  "runs_from": "aware",
  "reference": "Article 14(4)(a)",
  "due": {
    "kind": "time",
    "utc": "2027-01-09T16:40:00Z",
    "local": "2027-01-09T16:40:00Z"
  }
}
```

`step` is `early_warning`, `notification` or `final_report`. `runs_from` is the name of the top-level field with the start of the period: `aware`, `measure_available` or `notified`.

`due.kind` is one of:

- `time`: with `utc` and `local`;
- `date`: with `date`, `counted_from` and `possible_extension` (the Monday after a weekend date, or `null`);
- `start_not_given`: the time from which the period runs was not entered, so the field named in `runs_from` is `null`.

`--format markdown` prints the same content as the table, for a ticket or an incident log. `--format sarif` is not supported.
