# EU Cyber Resilience Act: questions from small makers

Short answers for small makers of paid apps, plugins and connected devices about the EU Cyber Resilience Act (CRA), Regulation (EU) 2024/2847.

**Disclaimer:** Hullmark is a tool, not legal advice and not a certification. This page summarises the Regulation and the Commission's guidance to help you prepare; it does not say whether the CRA applies to your product or what you must do. For a decision about a specific product, read the sources and, where needed, ask a lawyer.

Every answer names the articles, annexes or recitals of the Regulation it is based on. The sources are:

- **CRA**: [Regulation (EU) 2024/2847 on EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng), the legal text.
- **Guidance**: [Commission guidance C/2026/6013](https://data.europa.eu/eli/C/2026/6013/oj) on the application of the CRA. It explains the Regulation but is not legally binding.
- **ENISA**: the [announcement of the single reporting platform](https://www.enisa.europa.eu/news/the-cra-single-reporting-platform-is-launched) and its [FAQ](https://www.enisa.europa.eu/node/19439).

The same references are attached to each item of the readiness checklist in [`rules/cra/`](../rules/cra/).

Four questions have a longer guide with a checklist: [Does the CRA apply to my iOS or Android app?](guides/cra-ios-android-app.md), [How long must I provide security updates?](guides/cra-support-period.md), [Early warning within 24 hours](guides/cra-24-hour-early-warning.md) and [SBOM for the CRA](guides/cra-sbom.md).

## Questions

1. [What is the Cyber Resilience Act?](#what-is-the-cyber-resilience-act)
2. [Does the CRA apply to my product?](#does-the-cra-apply-to-my-product)
3. [Are mobile apps, desktop apps, plugins and devices covered?](#are-mobile-apps-desktop-apps-plugins-and-devices-covered)
4. [My app is free. Is that a commercial activity?](#my-app-is-free-is-that-a-commercial-activity)
5. [Does the CRA apply to open-source software?](#does-the-cra-apply-to-open-source-software)
6. [What about SaaS and my own backend?](#what-about-saas-and-my-own-backend)
7. [When do the obligations start?](#when-do-the-obligations-start)
8. [What are the 24-hour, 72-hour and 14-day notifications?](#what-are-the-24-hour-72-hour-and-14-day-notifications)
9. [Where do notifications go?](#where-do-notifications-go)
10. [Do I need an SBOM?](#do-i-need-an-sbom)
11. [How long do I have to provide security updates?](#how-long-do-i-have-to-provide-security-updates)
12. [What are important and critical products?](#what-are-important-and-critical-products)
13. [What else does the CRA expect from a manufacturer?](#what-else-does-the-cra-expect-from-a-manufacturer)
14. [What should I do now?](#what-should-i-do-now)
15. [What does Hullmark do, and what does it not do?](#what-does-hullmark-do-and-what-does-it-not-do)

## What is the Cyber Resilience Act?

An EU regulation with cybersecurity rules for "products with digital elements": software and hardware that connect to a device or network.

For manufacturers it sets out, among other things:

- security requirements for how the product is designed, developed and produced, based on a documented risk assessment (Article 13(1) to (4), Annex I Part I);
- how vulnerabilities are handled during the support period (Annex I Part II);
- reporting of actively exploited vulnerabilities and severe incidents (Article 14);
- information for users, technical documentation, an EU declaration of conformity and the CE marking (Article 13, Annexes II, V and VII, Articles 28 and 30).

Sources: CRA Articles 2, 3, 13, 14, 28, 30 and Annexes I, II, V, VII.

## Does the CRA apply to my product?

It can, if all of these are true:

- **It is a product with digital elements:** software, hardware with software, or a software or hardware component placed on the market on its own, including its remote data processing (Article 3(1)).
- **It connects:** its intended purpose or reasonably foreseeable use includes a direct or indirect, logical or physical data connection to a device or network (Article 2(1)). "Indirect" and "reasonably foreseeable" make this broad.
- **It is made available on the EU market:** supplied for distribution or use in the EU in the course of a commercial activity, paid or free of charge (Article 3(21) and 3(22)). Where the product is made available decides this, not where you are established.
- **No exclusion applies:** the CRA does not apply to products covered by the EU rules on medical devices, in vitro diagnostics, motor vehicle type-approval, certified civil aviation products and marine equipment (Article 2(2) to 2(4)), to products developed or modified exclusively for national security or defence or specifically designed to process classified information, or to identical spare parts (Article 2(6) and 2(7)).
  - **By delegated act:** the Commission may limit or exclude further products (Article 2(5)). Delegated Regulation (EU) 2025/1535 excludes two- or three-wheel vehicles and quadricycles under Regulation (EU) No 168/2013, except L1e vehicles designed to pedal. We found no other such act on 26 December 2026.
  - **Vehicle components:** under the guidance, a component for these vehicles, or for motor vehicles under type-approval, is excluded only if it is made exclusively for them (points 241 to 246).

Your role matters too. Most duties fall on the manufacturer: whoever develops or manufactures the product, or has it developed, and markets it under its own name or trademark (Article 3(13)). Whoever substantially modifies a product and makes it available is treated as a manufacturer (Article 22). Importers and distributors have their own duties (Articles 19 to 21).

Sources: CRA Articles 2, 3(1), 3(13), 3(21), 3(22), 19 to 22; [Delegated Regulation (EU) 2025/1535](https://eur-lex.europa.eu/eli/reg_del/2025/1535/oj/eng), Article 1; Guidance points 241 to 246.

## Are mobile apps, desktop apps, plugins and devices covered?

They can be. The Commission guidance lists standalone apps and computer programs, hardware with embedded software and standalone hardware as products with digital elements. It treats mobile apps from app stores, locally installed apps (also when built with web technologies) and browser extensions as products, because they run on the user's device.

A software component placed on the market on its own is a product too (Article 3(1)). For products meant to be integrated into other products, such as SDKs, libraries or plugins, the user information includes what the integrator needs (Annex II, point 8(f)).

The other conditions above still apply: a data connection, the EU market and a commercial activity.

Sources: CRA Article 3(1), Annex II point 8(f); Guidance points 20 and 21, examples 3 to 6.

## My app is free. Is that a commercial activity?

Not necessarily, but a price is not the only sign. Making available means supply in the course of a commercial activity, paid or free of charge (Article 3(22)). The articles do not define a commercial activity; recital 15 gives indicators besides a price:

- a price for technical support that does more than recover actual costs;
- an intention to monetise, for example a platform through which you monetise other services;
- requiring the processing of personal data as a condition of use, for reasons other than security, compatibility or interoperability;
- accepting donations that exceed the costs of the product.

The guidance treats a free and open-source app through which the publisher monetises other products or services, for example with advertisements, commissions or subscription fees, as placed on the market (example 14). Our reading of recital 15 is that the same applies to free apps that are not open source.

Recital 15 adds that accepting donations without the intention of making a profit is not a commercial activity. For free and open-source software supported only by donations, the guidance says that donations above the costs do not usually make it commercial, unless they work like a price, for example where access or updates depend on donating (points 61 and 62).

Sources: CRA Article 3(22), recital 15; Guidance points 61 and 62, example 14.

## Does the CRA apply to open-source software?

Free and open-source software that its manufacturer does not monetise is not supplied in a commercial activity (recital 18). How it is developed or financed does not decide this by itself (recital 18), and hosting it on a public repository or package manager is not by itself making it available (recital 20).

- **Open core:** the guidance treats a paid edition as placed on the market and a free community edition as not placed on the market (point 52). If a legal person, such as a company, supplies the community edition, the guidance says it has the duties of an open-source software steward for that edition (points 53 and 76); they apply from 11 December 2027. Answer the questions for the edition you assess.
- **Paid support:** support offered as a separate, optional service next to software that anyone can download freely does not by itself make the software commercial; a paid edition, or support bundled with access at a price above cost recovery, does (Guidance points 52 and 55 to 58).
- **Open-source software stewards:** a legal person, such as a foundation, that is not the manufacturer but systematically supports, on a sustained basis, the development of free and open-source software intended for commercial activities, and ensures its viability, has a lighter set of duties from 11 December 2027 (Article 3(14), Article 24, Article 71(2)) and is not subject to administrative fines (Article 64(10)(b)).
- **Components you use:** if you are a manufacturer and integrate open-source components, you exercise due diligence (Article 13(5)). If you find a vulnerability in a component, you report it to whoever makes or maintains the component, address and remediate it, and share the fix if you developed one (Article 13(6)).

Sources: CRA Articles 3(14), 13(5), 13(6), 24, 64(10)(b), recitals 18 to 20; Guidance points 52, 53, 55 to 58 and 76.

## What about SaaS and my own backend?

No article excludes SaaS by name. Under the definitions and the guidance, software that runs only remotely and is used only through a browser or remote API is not in itself a product with digital elements; a different law, Directive (EU) 2022/2555, applies to cloud services such as SaaS if the provider is medium-sized or larger (recital 12). Browser extensions, installed apps and mobile apps do run on the user's device and are products (Guidance points 20 and 21).

If you also supply a product, a backend that you design and develop, or have developed under your responsibility, is part of that product when the product could not perform one of its functions without it. This is "remote data processing" (Article 3(2)). Recital 11 gives a mobile app that reaches the manufacturer's API or database as an example. The requirements, the SBOM and vulnerability handling then cover that backend too.

Sources: CRA Article 3(1) and 3(2), recitals 11 and 12; Guidance points 20 and 21, section 8.

## When do the obligations start?

| Date | What |
|---|---|
| 10 December 2024 | The Regulation entered into force (Article 71(1)). |
| 11 June 2026 | Chapter IV, on bodies that carry out conformity assessment, applies (Article 71(2)). |
| **11 September 2026** | Reporting under Article 14 applies (Article 71(2)). This includes products placed on the market before 11 December 2027 (Article 69(3)). |
| **11 December 2027** | All other provisions apply (Article 71(2)). |

Products placed on the market before 11 December 2027 are subject to the CRA only if they are substantially modified on or after that date, apart from the reporting of Article 14 (Article 69(2) and 69(3)). Placing on the market concerns each individual product, not a type or model: a hardware unit first supplied in the EU from 11 December 2027 is covered even if its design is older (Guidance point 11). For standalone software, the guidance treats all copies of a version as placed on the market when that version is first offered (points 13 to 15). The guidance does not apply this to Article 69(2) in so many words; that it does apply is our reading.

Sources: CRA Articles 69 and 71; Guidance points 11 and 13 to 15, section 2.7.

## What are the 24-hour, 72-hour and 14-day notifications?

Deadlines for reporting an **actively exploited vulnerability** in your product. They have applied since 11 September 2026. The first two run from the moment you become aware of it:

- **within 24 hours:** an early warning, naming, where applicable, the Member States where the product is made available;
- **within 72 hours:** a vulnerability notification;
- **within 14 days** after a corrective or mitigating measure is available: a final report.

The 24 and 72 hours are outer limits: the early warning and the notification are due without undue delay. The notification and the final report are not needed if the information was already provided (Article 14(2)).

"Actively exploited" means there is reliable evidence that a malicious actor has exploited the vulnerability in a system without the owner's permission (Article 3(42)).

A **severe incident** having an impact on the security of your product has a similar sequence, also without undue delay and with the same exception for information already provided: an early warning within 24 hours, an incident notification within 72 hours and a final report within one month after the notification is submitted (Article 14(3) to 14(5)).

Also:

- After either event, you inform the affected users, and where appropriate all users, about it and, where necessary, about what they can do (Article 14(8)).
- Article 64 on penalties applies from 11 December 2027 (Article 71(2)). It says that microenterprises and small enterprises are not fined for missing the 24-hour early warning deadlines (Article 64(10)(a), as corrected in the [corrigendum of 2 July 2025](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ:L_202590555)). The duty to report has applied since 11 September 2026. The exemption does not change that duty or the other deadlines.
- The guidance says you do not have to report retroactively an exploitation you were already aware of before 11 September 2026. If you become aware of active exploitation on or after that date, the duty applies even if the vulnerability was known earlier (Guidance point 217).
- [`hullmark deadlines`](commands/deadlines.md) calculates these dates from the times you enter.

Sources: CRA Articles 3(42), 14(1) to 14(8), 64(10)(a), 69(3), 71(2); Guidance points 211 to 217; ENISA FAQ 13.

## Where do notifications go?

Through ENISA's single reporting platform, at the same time to the CSIRT (computer security incident response team) designated as coordinator and to ENISA (Article 14(1) and 14(3), Article 16). ENISA announced the launch of the platform on 11 September 2026.

The coordinator is the CSIRT of the Member State where you have your main establishment in the EU. If you have none, Article 14(7) sets an order of other Member States to use instead. ENISA's FAQ warns that a notification sent to the wrong CSIRT may be invalidated (FAQ 18). Work out in advance which CSIRT is yours, and create an EU Login account with multi-factor authentication. ENISA advises registering on the platform itself only when you need to submit a notification (FAQ 9).

Sources: CRA Articles 14(1), 14(3), 14(7), 16; ENISA announcement and FAQ 9 and 18.

## Do I need an SBOM?

Yes, if the CRA applies to your product, from 11 December 2027 (Article 71(2)). Manufacturers identify and document the vulnerabilities and components of the product, including by drawing up a software bill of materials (SBOM) in a commonly used, machine-readable format that covers at least the top-level dependencies (Annex I Part II, point 1).

- The SBOM is part of the technical documentation and is given to a market surveillance authority on reasoned request, where the authority needs it to check the requirements of Annex I (Annex VII, point 8).
- You do not have to publish it (Annex II, point 9; recital 77).
- If your product relies on your own backend (remote data processing), that backend is part of the product (Article 3(1) and 3(2)), so the SBOM should cover it too; that is our reading.
- Hullmark reads CycloneDX and SPDX JSON SBOMs and generates CycloneDX with Syft.
- The Commission may set the format and elements of the SBOM by implementing act (Article 13(24)). We found no such act in the EU Publications Office database on 26 December 2026.

Sources: CRA Articles 3(1), 3(2), 13(24), 71(2), Annex I Part II point 1, Annex II point 9, Annex VII point 8, recital 77.

## How long do I have to provide security updates?

For the support period you set. It reflects how long the product is expected to be in use and is at least five years, unless the product is expected to be in use for less time (Article 13(8)). Five years is a minimum, not a default.

- **Tell buyers:** the end date, at least month and year, is stated clearly at the time of purchase, and, where applicable, on the product, its packaging or by digital means. Where technically feasible, users are told when support ends (Article 13(19)).
- **Document the reasoning:** the information used to determine the support period goes into the technical documentation (Article 13(8), Annex VII point 4).
- **Free of charge:** security updates are disseminated without delay, with advisory messages, and free of charge. Only the price can be agreed otherwise, with a business user for a tailor-made product (Annex I Part II, point 8).
- **Keep them available:** each security update stays available for at least 10 years after it is issued, or for the rest of the support period if that is longer (Article 13(9)).
- **Only the latest version:** for software with later substantially modified versions, fixes may be provided in the latest version only, if users of earlier versions can move to it free of charge and without additional costs (Article 13(10)).

Sources: CRA Article 13(8) to 13(10), 13(19), Annex I Part II point 8, Annex VII point 4.

## What are important and critical products?

Products whose core functionality falls into a category of Annex III (important, class I or class II) or Annex IV (critical). The category decides which conformity assessment procedures you can use (Article 32).

- **Class I** includes, for example, password managers, standalone and embedded browsers, products with a VPN function, operating systems, routers, and smart home products with security functions such as smart locks and security cameras.
- **Class II** includes, for example, firewalls and intrusion detection or prevention systems.
- **Critical** products include smartcards and secure elements, and smart meter gateways.

Classification follows the core functionality (Article 7(1)). Integrating such a product as a component does not by itself subject the host product to the conformity assessment procedures for important or critical products: an app that embeds a web view is not, for that reason alone, a browser. Commission Implementing Regulation [(EU) 2025/2392](https://eur-lex.europa.eu/eli/reg_impl/2025/2392/oj/eng) gives the binding technical description of each category; read it before you decide.

A class I product may use internal control (module A, a self-assessment) only where harmonised standards, common specifications or a European cybersecurity certification scheme at level "substantial" or higher have been applied in full; otherwise it uses module B (EU-type examination) with module C (conformity to type), or module H (full quality assurance), under Article 32(2). On 26 December 2026 we found no harmonised standard cited in the Official Journal, no common specifications and no recognised certification scheme that would allow internal control for these products. Class II products need third-party assessment or certification (Article 32(3)). Free and open-source software in Annex III may use any route if its technical documentation is public when it is placed on the market (Article 32(5)).

Sources: CRA Articles 7(1), 32, Annexes III and IV; Implementing Regulation (EU) 2025/2392.

## What else does the CRA expect from a manufacturer?

Beyond reporting, the SBOM and the support period, from 11 December 2027 (Article 71(2)):

- **Risk assessment:** assess and document the cybersecurity risks of the product, update the assessment as appropriate during the support period, and use it to decide how each requirement of Annex I Part I applies (Article 13(2) to 13(4)).
- **Security requirements:** for example, no known exploitable vulnerabilities when the product is made available, a secure by default configuration, security updates, protection of data and access, and a limited attack surface (Annex I Part I, point 2).
- **Vulnerability handling:** fix vulnerabilities without delay, test regularly, publish information about fixed vulnerabilities, have a coordinated vulnerability disclosure policy, give a contact address for reporting vulnerabilities, and distribute updates securely (Annex I Part II).
- **User information:** the information and instructions of Annex II, including where to report vulnerabilities (point 2) and the end of the support period (point 7), kept available for at least 10 years or for the support period if that is longer (Article 13(18)).
- **Conformity assessment:** before you place the product on the market, carry out a conformity assessment procedure of Article 32, or have it carried out (Article 13(12)). Which procedures you can use depends on whether the product is [important or critical](#what-are-important-and-critical-products); for other products, internal control (module A, a self-assessment) is one of them (Article 32(1)).
- **Technical documentation, declaration and CE marking:** technical documentation with the content of Annex VII, an EU declaration of conformity (Article 28, Annex V) and the CE marking (Article 30). Keep the documentation and the declaration for at least 10 years after placing on the market, or for the support period if that is longer (Article 13(13)).

Sources: CRA Articles 13(2) to 13(4), 13(12), 13(13), 13(18), 28, 30, 31, 32, 71(2), Annexes I, II, V and VII.

## What should I do now?

Reporting already applies, and the other obligations follow on 11 December 2027. A practical order:

- [ ] Decide whether the CRA can apply to each product, and your role (Articles 2, 3, 22).
- [ ] Write a procedure for reporting actively exploited vulnerabilities and severe incidents: who decides, who is reachable, templates (Article 14).
- [ ] Find out which CSIRT coordinates your notifications (Article 14(7)) and create an EU Login account; register on the single reporting platform when you need to notify (ENISA FAQ 9).
- [ ] Generate an SBOM for each release (`hullmark sbom generate`) and keep it with your documentation (Annex I Part II, point 1).
- [ ] Publish a vulnerability disclosure policy and a contact address; `hullmark init` drafts the files for both (Annex I Part II, points 5 and 6).
- [ ] Decide the support period, state its end date where you sell the product, and write down why (Article 13(8) and 13(19)).
- [ ] Check whether your product falls into Annex III or IV (Articles 7, 8, 32).
- [ ] Start the risk assessment and the technical documentation (Article 13(2) to 13(4), Annex VII).

[`hullmark check`](commands/check.md) runs a readiness checklist and lists your gaps.

Sources: those named in each item.

## What does Hullmark do, and what does it not do?

Hullmark helps you prepare. Today it can:

- generate a CycloneDX SBOM with [Syft](https://github.com/anchore/syft), if Syft is installed, and summarise CycloneDX and SPDX SBOMs ([`hullmark sbom`](commands/sbom.md));
- check SBOM components for known vulnerabilities in [OSV](https://osv.dev) and flag those in the CISA Known Exploited Vulnerabilities catalog ([`hullmark vulns`](commands/vulns.md));
- draft `SECURITY.md`, `.well-known/security.txt` and a support period section for your README ([`hullmark init`](commands/init.md));
- run a readiness checklist that supports self-assessment, with a reference to the Regulation for every item ([`hullmark check`](commands/check.md));
- calculate the reporting deadlines of Article 14 from the times you enter ([`hullmark deadlines`](commands/deadlines.md)).

Hullmark does not:

- give legal advice or decide whether the CRA applies to your product;
- certify a product, make it meet the Regulation or replace a conformity assessment;
- send notifications to ENISA or a CSIRT, or draw up and sign your EU declaration of conformity;
- decide whether a vulnerability it lists is exploitable in your product.

It has no telemetry, and what it sends over the network is described in [privacy](privacy.md).

---

Last updated: 30 December 2026. We checked the Regulation text on 24 December 2026, and last checked the passages we cite from the guidance, the ENISA FAQ and Delegated Regulation (EU) 2025/1535 on 26 December 2026.
