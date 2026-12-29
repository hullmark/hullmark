---
title: "Does the CRA apply to my iOS or Android app?"
description: "When the EU Cyber Resilience Act can cover a mobile app: free apps, ads, subscriptions, companion apps, developers outside the EU, and key dates."
date: 2026-12-29
---

# Does the CRA apply to my iOS or Android app?

This guide helps you prepare. It is not legal advice and not a certification.

## Short answer

It can. The European Commission's guidance treats an app installed from an app store as a "product with digital elements" (Article 3(1); Guidance point 20). If you supply the app in the EU as part of a commercial activity, such as selling it or monetising it in another way, the EU Cyber Resilience Act (CRA) may apply. Free apps and developers based outside the EU can be covered too.

For apps in scope, including those already released, reporting duties have applied since 11 September 2026. Most other duties apply from 11 December 2027 (Articles 69 and 71(2)).

† marks **our reading**: a conclusion the sources do not state directly.

## What decides it?

- **A data connection.** The intended or reasonably foreseeable use includes a direct or indirect connection to a device or network (Article 2(1)). Offline apps can count: the Commission's FAQ says an offline text editor connects indirectly, through the operating system (FAQ 1.3).
- **The EU market.** What counts is where the app is offered, not where you are based (Articles 2(1), 3(22) and 14(7)).
- **A commercial activity.** This is assessed case by case, for example by how regular the supply is and what you intend (Guidance point 40).
- **No exclusion.** Some products, such as medical devices, are covered by other EU rules instead (Article 2(2) to 2(5)). Products developed or modified exclusively for national security or defence, or specifically designed to process classified information, are excluded too (Article 2(7)).

## My app is free. Does that matter?

A price is only one sign of a commercial activity. Others include an intention to monetise, and requiring personal data processing as a condition of use, unless it is exclusively to improve security, compatibility or interoperability (recital 15).

| Your case | What is known | Source |
|---|---|---|
| Free with ads | Can be in scope, because ads are a way to monetise.† The guidance does not discuss plain ad banners. | Recital 15; Guidance example 14 |
| In-app purchases, a subscription, or required data use for targeted ads or unrelated analytics | Can be in scope. The guidance says so for open-source apps, such as a VPN app that sells access to more servers. The same may hold for closed-source apps.† | Guidance examples 15 and 16 |
| Free, closed source, no monetisation | No blanket exemption. The case-by-case test applies.† | Recitals 15 and 18; Guidance point 40 |
| Open source, not monetised by its manufacturer | Not supplied in a commercial activity. The code must be public, under a free and open-source licence that lets anyone use, modify and redistribute it. A paid edition is assessed separately. A legal person behind the project may have "steward" duties from 11 December 2027. | Recital 18; Articles 3(48), 24 and 71(2); Guidance points 42 to 46, 52 and 53 |

## What about companion apps, web apps and client work?

| Your case | What is known | Source |
|---|---|---|
| Your device needs the app to do its job | App and device are one product, even if the app comes from a store. | Guidance point 25, example 9 |
| The device works fully as intended without the app, or is someone else's | Assess the app separately, as its own product.† | Guidance point 25 |
| Web app used only in a browser | Not in itself a product with digital elements. If it supports a function of your app or device, it can still be covered as part of that product. | Guidance point 21, example 5; Article 3(2) |
| Web app packaged for a store | The guidance treats a web app packaged for local installation as a product. Its example is for desktop; the same may hold for mobile.† | Guidance point 20, example 4 |
| SDK or library offered separately | A product in its own right when placed on the market. | Article 3(1) |
| App made only for your own use | Not placed on the market. An app built for a client is supplied to someone else, so this may not cover it.† | FAQ 1.5; Guidance point 24, example 7 |
| App not offered in the EU at all | Not made available on the EU market.† The sources do not discuss copies already installed there. | Articles 2(1) and 3(22) |
| Beta test | Unfinished software is allowed for the limited time needed for testing. A visible notice must say that the app does not comply with the CRA and will not be available for other purposes. The recitals also expect a risk assessment first, and that you meet the security and vulnerability handling requirements as far as possible. | Article 4(3); recital 37 |

## Who is responsible, you or the app store?

The manufacturer is the person or company that develops a product, or has it developed, and markets it under its own name or trademark (Article 3(13)). That can be a solo developer. Publishing through a store does not by itself make the store the manufacturer.† Recital 78 says that a business that is merely the provider of an online marketplace for a product is not an economic operator under the CRA, while one that also distributes the product is its distributor. It does not name app stores, and we found nothing on their legal role in the guidance or the FAQ.

## Is my server part of the product?

Yes, if the app could not perform one of its functions without it, and you built it or had it built under your responsibility (Article 3(2)).

Ready-made services, such as a support chat, are treated like components: assess the risks and choose them with care (Guidance points 200 to 202). The same goes for SDKs. If you find a vulnerability in one, report it to whoever makes or maintains it, and address and remediate it in your app. If you develop a fix for the SDK itself, share it with them (Article 13(5) and 13(6)).

## What about apps I released before December 2027?

- **Reporting applies to them too.** It covers actively exploited vulnerabilities and severe incidents. The early warning is due without undue delay, and at the latest within 24 hours of becoming aware (Articles 14 and 69(3)). You also inform the affected users (Article 14(8)). See [Early warning within 24 hours](cra-24-hour-early-warning.md).
- **The other duties apply only after a substantial modification** made from 11 December 2027 (Article 69(2)). This is a change that affects how the app meets the security requirements of Annex I Part I, or that changes its intended purpose (Article 3(30)). Security updates generally do not count as one, and neither do minor changes such as a new interface language (recital 39; Guidance points 104 to 108). A small feature can, if it adds risks your risk assessment did not cover, such as a "remember me" login (example 44).
- **A routine update keeps the original date.** All copies of a version count as placed on the market when it is first offered. Only a substantial modification gets a new date (points 13 to 15). We use that date for Article 69(2) too.†
- **An app that your device needs follows the device.** The dates above are only for standalone apps. If app and device are one product, each unit of the device has its own date (points 16 and 25). An app released in 2026 can be part of a device placed on the market in 2028.†
- **iOS and Android builds are distinct products** in the guidance (point 14). They may share a risk assessment and documentation if their cybersecurity properties do not differ. The assessment must reflect different software stacks or update mechanisms (points 174 to 177).

## Checklist

- [ ] List every edition and platform build you offer in the EU. Write down whether you supply each one commercially, and why.
- [ ] Check the exclusions, and whose name the app is marketed under.
- [ ] List your own backends and the services and SDKs you use.
- [ ] Find out which national incident response team (CSIRT) receives your reports (Article 14(7)).
- [ ] Create an EU Login account with multi-factor authentication. ENISA advises registering on its reporting platform only when you need to notify (ENISA FAQ 9).
- [ ] Check whether the app's core function is listed in Annex III, for example a password manager or VPN. Products outside Annexes III and IV can use self-assessment (Article 32(1); Guidance point 137).
- [ ] Note when each version was first offered in the EU. We suggest a risk assessment before the first update with new features that you release from 11 December 2027, so that you can tell whether the update is a substantial modification (Articles 3(30) and 69(2)).
- [ ] For apps first offered or substantially modified from that date, plan the risk assessment, vulnerability handling, an [SBOM](cra-sbom.md) (a list of the app's components), [support period](cra-support-period.md), user information, technical documentation, conformity assessment, EU declaration of conformity and CE marking (Articles 13, 28 and 30 to 32; Annexes I, II, V and VII).

## How Hullmark can help

[Hullmark](https://github.com/hullmark/hullmark) is an open-source command-line tool that helps you prepare. It does not decide whether the CRA applies to your app. `hullmark check` asks about your app and lists the gaps, each with the article it comes from; it supports self-assessment. `hullmark sbom generate` creates an SBOM with [Syft](https://github.com/anchore/syft), if Syft is installed, and `hullmark vulns` checks it for known vulnerabilities. There are [binaries for Linux and Windows](../../README.md#install). On macOS, [build from source](../../README.md#build-from-source).

Syft reads the lock files of an app project, not the finished app. Without a lock file, the libraries are missing from the SBOM:

- **Android:** Syft needs a `gradle.lockfile`, which you have to [turn on](../commands/sbom.md#gradle-and-android).
- **iOS:** Syft reads `Package.resolved` and `Podfile.lock`. OSV, the database that `vulns` uses, does not cover CocoaPods, so pods are listed but not checked.
- **Flutter:** Syft reads `pubspec.lock`. The native Android and iOS parts need their own lock files.

[SBOM for the CRA](cra-sbom.md) shows the commands with their output.

## Sources

- **CRA:** [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng), the legal text.
- **Guidance:** [Commission guidance C/2026/6013](https://data.europa.eu/eli/C/2026/6013/oj). Not legally binding.
- **FAQ:** [CRA FAQ by the Commission's services](https://digital-strategy.ec.europa.eu/en/library/cyber-resilience-act-implementation-frequently-asked-questions), version 1.4. Not binding, and not an official Commission position.
- **ENISA:** [FAQ on the single reporting platform](https://www.enisa.europa.eu/node/19439), updated 17 November 2026.

---

Updated on 29 December 2026. Last checked: the Regulation on 29 December 2026, against the version published in the Official Journal; the guidance and the FAQs on 23 December 2026. Commands tested with Hullmark 0.1.0 and Syft 1.57.2.

**Disclaimer:** Hullmark is a tool, not legal advice and not a certification. This guide helps you prepare. It does not say whether the CRA applies to your app. For a decision about a specific product, read the sources or ask a lawyer.
