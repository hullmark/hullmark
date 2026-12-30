# CRA early warning within 24 hours: what to prepare

This guide helps you prepare for a report that is due within 24 hours. It includes a one-page sheet to fill in now. It is not legal advice.

## Short answer

If the EU Cyber Resilience Act (CRA) [applies to your product](cra-ios-android-app.md) and you become aware that a vulnerability in it is being actively exploited, you send an early warning without undue delay, and at the latest within 24 hours (Article 14(2)(a)). It goes through ENISA's single reporting platform to a national incident response team (CSIRT) and to ENISA at the same time (Article 14(1)).

This has applied since 11 September 2026, also to products released earlier (Articles 69(3) and 71(2)).

24 hours is too short to work out who decides, which CSIRT is yours and in which countries you sell. Settle that now. It fits on [one page](#the-reporting-sheet).

† marks **our reading**: a conclusion the sources do not state directly.

## What has to be reported?

An **actively exploited vulnerability** in your product: there is reliable evidence that a malicious actor has exploited it in a system without the owner's permission (Article 3(42)).

| What you learn | Answer | Source |
|---|---|---|
| Attackers use a flaw in your product against your users | Report it. | Article 14(1); recital 68 |
| A researcher finds a flaw in good faith, and nobody has abused it | Not subject to mandatory reporting. Handle it and fix it. Article 15 provides for voluntary reports; it applies from 11 December 2027. ENISA says its platform does not take voluntary reports yet. | Recital 68; Articles 15(1) and 71(2); ENISA FAQ 4 |
| A library in your product has a known exploited vulnerability | Check at once whether it can be, or has been, exploited in your product. The guidance says you do not have to report it if it is not exploitable or not exploited there. If it has been exploited in your product, report it. | Guidance point 218 |
| Someone puts malicious code into your update channel | This can be a severe incident. It has its own reports, also with an early warning within 24 hours. | Article 14(3) to 14(5); recital 68 |
| You knew about the exploitation before 11 September 2026 | The guidance says you do not have to report it retroactively. | Guidance point 217 |

The duty does not end with the support period (Guidance point 210).

## When do the 24 hours start?

When you become aware of the active exploitation. The guidance describes this as having a reasonable degree of certainty after an initial assessment, and it expects you to assess a suspicious event immediately (points 213 and 214).

- A published CVE or an e-mail that only describes a flaw does not by itself start the clock.† It is a reason to assess at once. A message with reliable evidence that the flaw is being exploited in your product can make you aware, sometimes straight away (Guidance points 213 and 214; Commission FAQ 5.1).
- Write down when you became aware and why, with the time zone. The 24-hour and 72-hour limits run from that time. The 14 days for the final report run from the moment a corrective or mitigating measure is available (Article 14(2)).
- The clock also runs at night, at weekends and on holidays.†

A signal can also come from outside, for example from a user, a researcher or a CSIRT. So make sure that someone reads your security contact address.

## What goes into each report?

| Report | At the latest | Content named in the Regulation |
|---|---|---|
| Early warning | 24 hours after you became aware | Where applicable, the Member States where you know the product has been made available (Article 14(2)(a)) |
| Vulnerability notification | 72 hours after you became aware | General information, as available: the product, the general nature of the exploit and of the vulnerability, the measures you have taken, the measures users can take. Where applicable, how sensitive you consider the information (Article 14(2)(b)) |
| Final report | 14 days after a corrective or mitigating measure is available | A description of the vulnerability with its severity and impact, information about the attacker if you have it, and details of the security update or other corrective measures (Article 14(2)(c)) |

The first two are due without undue delay, so do not wait for the limit. The second and third are not needed if you have already provided the information (Article 14(2)).

You do not need a root cause or a fix to send the early warning: the Regulation does not ask for either at that stage.† The platform's form can ask for more than the table. We do not list its fields here; see ENISA's [user manual](https://www.enisa.europa.eu/sites/default/files/2026-12/SRP%20-%20User%20Manual%20-%20ARs%20v1.6.pdf).

The CSIRT may ask for an intermediate report (Article 14(6)).

This guide covers vulnerabilities. For a severe incident, the early warning also says whether you suspect unlawful or malicious acts. The 72-hour notification gives general information on the nature of the incident, an initial assessment, and the measures taken and available to users. The final report is due within one month after you submit that notification, and covers at least a detailed description, the likely threat or root cause, and the mitigation measures (Article 14(4)).

## Who receives it, and how?

You submit once, on the single reporting platform. Your CSIRT receives it, and ENISA can see it at the same time (Article 14(7)). ENISA [announced the launch](https://www.enisa.europa.eu/news/the-cra-single-reporting-platform-is-launched) of the platform on 11 September 2026.

**Which CSIRT is yours?** Use the first line that fits (Article 14(7)):

1. You have an establishment in the EU: the Member State where decisions about the cybersecurity of your products are mainly taken. If that cannot be determined, the one where you have the establishment with the most employees in the EU.
2. You have none, but an authorised representative in the EU: the Member State of the representative who acts for most of your products.
3. An importer: the Member State of the one who places most of your products on the market.
4. A distributor: the Member State of the one who makes most of your products available.
5. None of these: the Member State where most of your users are. You may send later reports to the same CSIRT.

Get this right in advance: ENISA warns that a notification sent to the wrong CSIRT may be invalidated (ENISA FAQ 18). For a sole developer outside the EU without a representative, importer or distributor, line 5 applies, so you need user numbers per country.† Whether an app store counts as a distributor is open; see [who is responsible](cra-ios-android-app.md#who-is-responsible-you-or-the-app-store).

**Which account do you need?** An EU Login account with multi-factor authentication. Create it now. ENISA advises registering on the platform itself only when you need to notify (ENISA FAQ 9).

## What do I tell users?

You inform the affected users, and where appropriate all users, about the vulnerability and, where necessary, about what they can do to reduce the impact (Article 14(8)). The Regulation gives no number of hours for this. If you do not do it in a timely manner, the CSIRTs may inform users themselves.

The guidance says that this follows the risk and does not mean publishing every detail (points 219 to 221). Prepare the channel now: an in-app message, an e-mail list or an advisory page.

## What if I miss the 24 hours?

Report anyway. Article 64 on penalties applies from 11 December 2027 (Article 71(2)). It says that microenterprises and small enterprises are not fined for missing the 24-hour deadline (Article 64(10)(a), as [corrected on 2 July 2025](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ:L_202590555)). The duty to report and the other deadlines remain. We did not check whether national rules set penalties before 11 December 2027.

The mere act of reporting does not increase your liability (Article 17(4)). Article 17 also applies from 11 December 2027; Article 14 already applies.

## The reporting sheet

Copy this into a file that you can open when your own systems are down. Fill in the first part now. Keep the file private: once filled in, it can describe a vulnerability that is not fixed yet.

```text
PREPARED IN ADVANCE
Products and supported versions:
Member States where each product is available:
Our CSIRT, and why (Article 14(7)):
Who decides that we report / who replaces them:
Who submits (EU Login with multi-factor authentication) / who replaces them:
Where the SBOM of each version is:
How we reach users (in-app message, e-mail, web page):

WHEN IT HAPPENS
Became aware (date, time, UTC offset):
Evidence that it is being exploited:
Affected product and versions:
General nature of the vulnerability and the exploit:
What we have done:
What users can do:
How sensitive this information is:
Measure available since (date, time, UTC offset):
Sent: early warning / notification / final report / users informed:
```

## Checklist

- [ ] Fill in the first part of the reporting sheet.
- [ ] Look up the countries in which you offer each product, for example in your store settings.
- [ ] Work out your CSIRT and write down why.
- [ ] Create the EU Login account, turn on multi-factor authentication, and do the same for a second person if you have one.
- [ ] Publish a security contact address and make sure someone reads it, also during holidays.
- [ ] Keep an [SBOM](cra-sbom.md) for each released version, so that you can tell quickly which versions contain a vulnerable library.
- [ ] Prepare a short message to users: what happened, which versions, what to do.
- [ ] Practise once: choose a made-up case, note the time, and fill in the second part. Do not submit a practice report on the platform.

## How Hullmark can help

[Hullmark](https://github.com/hullmark/hullmark) is an open-source command-line tool that helps you prepare. It does not decide whether you must report, and it does not send anything to ENISA or a CSIRT. [`hullmark deadlines`](../commands/deadlines.md) counts the times from the moment you enter, without a network connection:

```console
$ hullmark deadlines --type vulnerability --aware 2027-03-02T09:30+01:00
Reporting deadlines for an actively exploited vulnerability

Aware:  Tue 2027-03-02 09:30 +01:00

Report                  No later than (UTC)   No later than (+01:00)  Article
Early warning (24 h)    Wed 2027-03-03 08:30  Wed 2027-03-03 09:30    14(2)(a)
Notification (72 h)     Fri 2027-03-05 08:30  Fri 2027-03-05 09:30    14(2)(b)
Final report (14 days)  needs --measure-available                     14(2)(c)

Final report: 14 days after a corrective or mitigating measure is available; add --measure-available to get the date.
Note: ENISA's platform may show an earlier or later due date for the notification. The limit in Article 14 is 72 hours after you became aware.

These dates are a planning aid, not legal advice. Do not wait for them: the CRA asks for the early warning and the notification without undue delay. The dates are not moved for weekends or public holidays.
Regulation (EU) 2024/2847: https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng
```

Once a fix or workaround is out, add `--measure-available` with its time to get the date of the final report. `--format markdown` prints the same as Markdown for your incident log. For a severe incident, use `--type incident`.

Before anything happens, `hullmark vulns` shows which components of your SBOM have known vulnerabilities, and which of those are in the CISA catalog of known exploited vulnerabilities (KEV). `hullmark init` drafts a `SECURITY.md` and a `security.txt` with your contact address.

There are [binaries for Linux and Windows](../../README.md#install). On macOS, [build from source](../../README.md#build-from-source).

## Sources

- **CRA:** [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng), the legal text: Articles 3(42), 14, 15, 17, 64(10), 69(3) and 71(2), recital 68.
- **Guidance:** [Commission guidance C/2026/6013](https://data.europa.eu/eli/C/2026/6013/oj), points 210 to 221. Not legally binding.
- **FAQ:** [CRA FAQ by the Commission's services](https://digital-strategy.ec.europa.eu/en/library/cyber-resilience-act-implementation-frequently-asked-questions), version 1.4. Not binding, and not an official Commission position.
- **ENISA:** [FAQ on the single reporting platform](https://www.enisa.europa.eu/node/19439), updated 17 November 2026; [user manual v1.6](https://www.enisa.europa.eu/sites/default/files/2026-12/SRP%20-%20User%20Manual%20-%20ARs%20v1.6.pdf), December 2026.

---

Updated on 30 December 2026. Sources last checked on 29 December 2026. Commands tested with Hullmark 0.1.1.

**Disclaimer:** This guide is not legal advice and not a certification. It does not say whether you have to report a specific event. For a decision about a specific case, read the sources or ask a lawyer.
