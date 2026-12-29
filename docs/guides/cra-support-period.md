---
title: "How long must I provide security updates under the CRA?"
description: "How to choose a support period under the EU Cyber Resilience Act: the five-year minimum, shorter cases, new versions, and what to tell users."
date: 2026-12-29
---

# How long must I provide security updates? Choosing a support period

This guide helps you prepare. It is not legal advice and not a certification.

## Short answer

At least five years, and longer if people are expected to use the product for longer. A shorter period is possible only if the product is expected to be in use for less than five years; the period then matches that expected time. If the EU Cyber Resilience Act (CRA) [applies to your product](cra-ios-android-app.md), you set this support period and handle the product's vulnerabilities, including with security updates, until it ends (Article 13(8); Annex I Part II, point 2).

You state the end date at the time of purchase and record in the technical documentation what you based the period on (Article 13(8) and 13(19)). This covers products placed on the market from 11 December 2027, and older ones that are substantially modified from that date (Articles 69(2) and 71(2)). A substantial modification is a change that affects how the product meets the security requirements of Annex I Part I, or that changes its intended purpose (Article 3(30)). Security updates generally are not one (recital 39; Guidance points 104 to 108).

Reporting actively exploited vulnerabilities and severe incidents is a separate duty that [already applies](#what-do-i-tell-users).

† marks **our reading**: a conclusion the sources do not state directly.

## How do I choose the period?

Start with how long people are expected to use the product. Then weigh the factors in Article 13(8), giving each its due weight.

- **You must consider** what users reasonably expect, the nature and intended purpose of the product, and relevant EU law on product lifetimes.
- **You may also consider** the support periods of similar products from other manufacturers and of third-party components that provide core functions, whether the operating environment will still be available, and guidance from the Commission and from ADCO, the group of national market surveillance authorities.

Five years is a minimum, not a default: operating systems and video editors, for example, are often expected to be used for longer (Guidance point 126; recital 60).

The Commission can also set minimum periods for specific product categories, where market surveillance data suggests that support periods are inadequate (Article 13(8)). On 26 December 2026 we found no such act in the EU Publications Office database or on the Commission's [CRA page](https://digital-strategy.ec.europa.eu/en/factpages/cyber-resilience-act-implementation). Check again before you decide.

## What does that mean for my product?

| Your case | What is known | Source |
|---|---|---|
| Ordinary app, no clear end of life | Unless you can show that people will use it for less time, plan for at least five years, and longer if they are likely to use it longer.† | Article 13(8); Guidance point 128 |
| App for a single event | Can have a short period if people stop using it after the event; document why.† An app that people return to every year does not fit.† The recital's example is a contact tracing app for a pandemic. | Recital 60 |
| Subscription app | Recital 60 mentions apps that by nature can only be offered by subscription and stop working when it ends. Such an app can have a shorter period if it is also expected to be in use for less than five years. A monthly plan does not by itself mean a one-month period, because many users renew.† If a free part keeps working, the subscription alone does not shorten the period.† | Recital 60; FAQ 4.5.2 |
| App your own device needs | The app and the device are one product. The period then follows the expected use of the device.† | Guidance points 25 and 134 |
| An operating system version loses support | You may weigh this when you set the period. It does not end the period automatically.† | Article 13(8) |
| Support for an SDK or library ends | You still deal with its vulnerabilities: mitigate, replace the component or write a patch. | FAQ 4.3.7 |
| App taken off sale | The period continues for versions already placed on the market.† | Article 13(8) and 13(9) |
| Standalone app version released before 11 December 2027 | No support period required unless you substantially modify it from that date. We count from the version's first release.† Reporting still applies. If your device needs the app, the date of each device unit counts instead. | Articles 69(2) and 69(3); Guidance points 13 to 16 and 25 |

## What do I do during the period?

- **Handle vulnerabilities in the whole product**, including its components (Article 13(8)). Assess the risk and act without delay (Annex I Part II, point 2). Depending on the risk, a mitigation or configuration advice can be enough instead of a patch (FAQ 4.3.1).
- **Do not charge for security updates.** The exception is a tailor-made product where you agreed otherwise with a business user (Annex I Part II, point 8).
- **Send security updates out without delay**, with a message that gives users the relevant information, including what they may need to do (Annex I Part II, point 8).
- **Separate security updates from feature updates** where technically feasible (Annex I Part II, point 2).
- **Keep each security update available** for at least 10 years after you issue it, or until the support period ends if that is later (Article 13(9)). This does not mean 10 years of new fixes.

## Does a new version restart the clock?

Not automatically. Each substantially modified version needs a declared support period under the same rules: at least five years, unless its expected use is demonstrably shorter (Guidance points 128 and 131). If the change does not affect the factors behind the original period, that period continues, even if less than five years remain (points 128 and 134). The guidance's examples of this are hardware products.

You can stop fixing vulnerabilities in older versions if their users can move to the latest substantially modified version free of charge and without extra hardware or software costs (Article 13(10)). Normal update effort is not an extra cost. Having to buy new hardware is (Guidance point 130). Reporting and the other vulnerability handling duties still apply. Where feasible, tell users who stay on an older version that its support has ended (point 131).

- **Paid upgrades.** If version 2 costs money, version 1 still needs free fixes until its own period ends.†
- **Higher system requirements.** If some users need a new phone for the latest version, this rule may not cover them.†

## What do I tell users?

State the end date, at least the month and year, clearly and in an easily accessible way at the time of purchase and, where applicable, on the product, its packaging or by digital means (Article 13(19)). The user information also states the end date and the type of technical security support you offer (Annex II, point 7). For a free download, we suggest showing the date where people decide to install.

When support ends, notify users if technically feasible (Article 13(19)). You still report actively exploited vulnerabilities and severe incidents after that (Guidance point 210). This duty has applied since 11 September 2026, also to older products (Articles 14 and 69(3)). See [Early warning within 24 hours](cra-24-hour-early-warning.md).

## Example

This example is ours. It counts the period from the first release of a version (Guidance points 13 to 15).†

1. You first offer version 1.0 in the EU on 15 January 2028. User data suggests about six years of use, so you state "Security updates until the end of January 2034".
2. In 2030 you release version 2.0, a substantial modification. It is a free update and runs on the same devices.
3. You reassess the expected use and declare a period for 2.0, again at least five years unless the exceptions above apply. From then on you may fix vulnerabilities in 2.0 only.

## Checklist

- [ ] Estimate how long people use your product, from user data, support requests and comparable products.
- [ ] Check the end-of-support dates of key SDKs, frameworks and operating system versions.
- [ ] Set the period, and put your reasons in the technical documentation (Articles 13(8) and 31; Annex VII, point 4).
- [ ] Publish the end date where people get the product, and in the user information.
- [ ] Decide your version policy: free upgrades, or fixes for older versions.
- [ ] Plan how to keep old updates available, announce the end of support, and deliver fixes after an app goes off sale.
- [ ] Reassess the period at each substantial modification.

## How Hullmark can help

[Hullmark](https://github.com/hullmark/hullmark) is an open-source command-line tool that helps you prepare. It does not choose the period for you. Once you have a date, `hullmark init --support-until 2034-01` drafts a `SECURITY.md`, a `security.txt` and this section for your README:

```text
## Support period

We provide security updates for this product until at least
the end of January 2034. See [SECURITY.md](SECURITY.md) for the supported
versions and how to report a vulnerability.
```

Fill in the `[REPLACE: ...]` placeholders in the drafts and review every line before you publish.

During the period, run `hullmark vulns` regularly on the [SBOM](cra-sbom.md) (the list of components) of each version you support. It checks the components for known vulnerabilities, also ones published after your release.

There are [binaries for Linux and Windows](../../README.md#install). On macOS, [build from source](../../README.md#build-from-source).

## Sources

- **CRA:** [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng), the legal text.
- **Guidance:** [Commission guidance C/2026/6013](https://data.europa.eu/eli/C/2026/6013/oj). Not legally binding.
- **FAQ:** [CRA FAQ by the Commission's services](https://digital-strategy.ec.europa.eu/en/library/cyber-resilience-act-implementation-frequently-asked-questions), version 1.4. Not binding, and not an official Commission position.

---

Updated on 29 December 2026. Last checked: the Regulation on 29 December 2026, against the version published in the Official Journal; the guidance and the FAQ on 23 December 2026. Commands tested with Hullmark 0.1.0.

**Disclaimer:** Hullmark is a tool, not legal advice and not a certification. This guide helps you prepare. It does not say which support period is right for your product. For a decision about a specific product, read the sources or ask a lawyer.
