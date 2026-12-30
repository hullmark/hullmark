# CRA risk assessment: a filled-in example and a template

This guide shows what a cybersecurity risk assessment for the EU Cyber Resilience Act (CRA) can look like for a small product. It has a short method, a filled-in example for a made-up mobile app with a backend, and an [empty template](#empty-template). It is not legal advice.

## Short answer

If the CRA [applies to your product](cra-ios-android-app.md), you assess its cybersecurity risks, write the assessment down and use it from planning to maintenance (Article 13(2) and 13(3)). It contains at least:

- an analysis of the risks, based on what the product is for, how people can be expected to use it, where it runs, and how long it is expected to be in use;
- for each security requirement in Annex I Part I, point (2): whether it applies, and how you implement it;
- how you apply Annex I Part I, point (1), and the vulnerability handling requirements of Part II.

The assessment is part of the technical documentation (Article 13(4)). This applies from 11 December 2027. A product placed on the market before that date is covered only if you substantially modify it from then on (Articles 69(2) and 71(2)).

† marks **our reading**: a conclusion the sources do not state directly.

## What does the CRA ask for?

| Question | Answer | Source |
|---|---|---|
| What is it for? | To minimise risks, prevent incidents and limit their impact, also on the health and safety of users. You take the result into account in planning, design, development, production, delivery and maintenance. | Article 13(2) |
| What if a requirement does not apply? | Give a clear justification in the technical documentation. If there is still a risk, address it in another way, for example by informing users. The guidance says that you cannot pass a risk on to users to make up for shortcomings in the design. | Article 13(4); recital 55; Guidance point 161 |
| Can I leave out parts of vulnerability handling? | Plan for all of it. Recital 54 says that manufacturers should meet all of these requirements throughout the support period. | Recital 54; Annex I Part II |
| When do I update it? | As appropriate during the [support period](cra-support-period.md), and where applicable when you learn of new vulnerabilities or get relevant information from others. | Article 13(3) and 13(7) |
| Is there an official form or scale? | Articles 13(2) to 13(4) set none. The scale below is our suggestion. | Article 13(2) to 13(4) |
| Must I publish it? | Generally not, as far as we found.† One exception: if your product is free and open-source software in an Annex III category and you use self-assessment on the basis of Article 32(5), the technical documentation has to be public, and the assessment is part of it. An authority can ask for it with a reasoned request. The user information does name known or foreseeable circumstances that may lead to significant risks. | Articles 13(4), 13(22) and 32(5); Annex II, point 5 |
| One assessment for iOS and Android? | The guidance allows a shared one if the cybersecurity properties do not differ. It must reflect different software stacks or update mechanisms. | Guidance points 174 to 177 |

## A short method

1. **Describe the product:** purpose, users, foreseeable use and misuse, environment, expected time in use, parts. Include your own backend if the app cannot perform one of its functions without it (Article 3(2)).
2. **List the assets:** what would hurt someone if it were read, changed, lost or unavailable? Think of data, accounts, keys and functions.
3. **Find the risks.** For each part and connection, ask:
   - Who could misuse this, and how?
   - What if a component has a vulnerability, or a phone is lost?
   - What if our own accounts or keys are stolen?
   - What if the service is down, or a provider we rely on is breached? Could our product harm others?
   - For a device: what if someone opens it or connects to its debug port?
4. **Rate each risk** before and after your measures. The CRA describes a risk as a combination of how large the loss or disruption is and how likely the incident is (Article 3(37)). We multiply two numbers:

   | | 1 | 2 | 3 |
   |---|---|---|---|
   | **Likelihood (L)** | Needs rare skill, access or luck | Possible for a motivated attacker | Easy, automated or already common |
   | **Impact (I)** | Small nuisance | Loss for one or a few users, or an outage for many | Serious loss for many users, sensitive data such as health data, or safety |

   1 to 2 is low, 3 to 4 is medium, 6 to 9 is high.
5. **Decide:** remove the cause or reduce the risk. For what is left, write down why the measures are enough for the intended purpose and the foreseeable use, who decided, and when you look again. The guidance says that your own risk tolerance, strategy or costs do not count here, and that you may place a product on the market only when the remaining risks have been sufficiently addressed (points 157 to 159). We suggest not to release with a high risk left.
6. **Go through Annex I** and write one line per requirement.

Ten rows about your product are more useful than fifty copied ones.

## Worked example

Example Lists and its maker do not exist. The measures and ratings show the level of detail. They are not advice for a real product, and they do not mean that such a product would meet the Regulation. The list of risks is not complete; your product will have others.

Keep your own assessment out of public repositories, unless it has to be public (Article 32(5)): it lists your weak points.

**Example Lists 3.2**, apps for Android and iOS with a backend. Assessment 1.0 of 10 January 2028, before release. Prepared by the developer, approved by the owner. Next review by July 2028.

### 1. Product and use

- **Intended purpose:** keep shopping and to-do lists on a phone and share them with family. Sharing needs a paid yearly plan.
- **Users:** consumers.
- **Foreseeable use beyond that:** a small shop uses it for orders; children use a parent's account.
- **Foreseeable misuse:** users store passwords in a list, or post a share link in a public group.
- **Conditions of use:** private phones, often on public Wi-Fi; phones get lost or are handed to others.
- **Expected time in use:** six years, from our records of how long customers stay.
- **Parts:** two apps with a local database; our own API and database on rented servers. Sharing does not work without the backend, so it is part of the product.
- **Differences between the apps:** each platform has its own secure storage for session keys and its own store for updates. We checked every risk below for both apps; the ratings are the same.
- **Services from others:** hosting, e-mail delivery, app stores.

### 2. Assets

| Asset | Where it is | What must not happen |
|---|---|---|
| Lists | Phone, backend, backups | Read by strangers, changed, lost |
| Accounts (e-mail address, password hash, sessions) | Backend, phone | Taken over |
| Signing keys, store and hosting accounts | Build service, password manager | Used by someone else |
| Reading and editing lists | Phone | Unavailable in the shop |

### 3. Risks

| No. | What could happen | L × I before | Measures | L × I after |
|---|---|---|---|---|
| R1 | Attackers try passwords leaked from other sites and take over some accounts | 3 × 2 = 6, high | Limit on attempts, known leaked passwords refused, optional second factor, e-mail about a sign-in on a new device | 1 × 2 = 2, low |
| R2 | A user changes an ID in an API request and reads other people's lists | 2 × 3 = 6, high | One central permission check, a test for every endpoint, random IDs | 1 × 3 = 3, medium |
| R3 | Traffic is read or changed on public Wi-Fi | 2 × 2 = 4, medium | TLS only; the apps block unencrypted connections | 1 × 2 = 2, low |
| R4 | Someone reads the lists on a lost, unlocked phone | 2 × 1 = 2, low | Optional app lock, sign out other devices | 2 × 1 = 2, low (the lock is optional, so we do not count it) |
| R5 | A library in the app or backend has an exploitable vulnerability | 3 × 3 = 9, high | SBOM and scan for every release and every night, few libraries; the backend is updated within 48 hours if a flaw can be reached from the internet; the API account has limited database rights | 1 × 3 = 3, medium |
| R6 | A stolen build or store account is used to ship a malicious update | 2 × 3 = 6, high | Hardware keys for these accounts, signing only in the build service, two people approve a release | 1 × 3 = 3, medium |
| R7 | The backend is overloaded or down, for example because the hosting provider fails | 2 × 2 = 4, medium | Lists work offline and sync later, rate limits | 2 × 1 = 2, low |
| R8 | A sync error makes all phones retry at once and overloads other services | 2 × 2 = 4, medium | Growing, random waiting time between retries; a switch on the server to pause sync | 1 × 2 = 2, low |
| R9 | A list with passwords is shared by a public link | 2 × 2 = 4, medium | Links expire after 7 days and can be revoked; app and instructions say not to store passwords | 1 × 2 = 2, low |
| R10 | Data stays on the server after a user leaves | 2 × 2 = 4, medium | "Delete account and data" in the app, backups deleted after 30 days | 1 × 2 = 2, low |
| R11 | The hosting or e-mail provider is breached, and attackers read lists or password reset links | 2 × 3 = 6, high | Database and backups encrypted with a key kept at another provider, no lists in e-mails, reset links work once and for 15 minutes, a reset also needs the second factor if it is on, and the app reports every reset on the user's other devices | 1 × 3 = 3, medium |

**Why the remaining medium risks are sufficiently addressed** (owner, 10 January 2028):

- **R2:** a missed check would affect many users, but every endpoint has a test and a second person reviews changes. We look at it again after any report from outside.
- **R5:** new vulnerabilities cannot be ruled out, but we scan every night, close flaws that can be reached from the internet within 48 hours, and limit what the API account can do. We look at it again if we miss a target time twice.
- **R6:** an attacker would need a hardware key and the approval of a second person. We look at it again at any sign of misuse in the account logs.
- **R11:** a stolen copy of the database cannot be read without the key. An attacker inside the running server or the e-mail system could still reach some data; that needs rare access, and users see every password reset in the app. We look at it again when we change a provider or one reports an incident.

If you work alone, write what you do instead of a second person, for example an alert for every sign-in to your store and build accounts.

### 4. Requirements for the product (Annex I Part I)

**Point (1), level of security based on the risks:** the measures for points (a) to (m) address every risk in section 3, and we found no risk that needs another measure. Not shown yet, because row (h) is open.

| Point (2) | Requirement, in short | Applies | How we implement it, or why it does not apply | Risks |
|---|---|---|---|---|
| (a) | No known exploitable vulnerabilities | Yes | Scan before each release; every finding gets a decision and a reason. No release with a finding that is exploitable in the product | R5 |
| (b) | Secure by default, reset possible | Yes | Lists are private; no link exists until the user creates one. "Reset app" restores the original settings | R9 |
| (c) | Security updates, automatic where applicable | Yes | Through the app stores, automatically unless the user turns that off. The app shows a notice about a security update, and the user can postpone it. We update the backend | R5 |
| (d) | Protection from unauthorised access, reports of it | Yes | Accounts, permission check for each list, optional app lock, sign-out of other devices, e-mail about a sign-in on a new device, short-lived reset links | R1, R2, R4, R11 |
| (e) | Confidentiality of data | Yes | TLS, storage encryption of the phone, encrypted database and backups | R2, R3, R9, R11 |
| (f) | Integrity of data, commands, programs, configuration | Yes | Signed apps, TLS, checksum of the local database with a message if it is damaged | R3, R6 |
| (g) | Only necessary data | Yes | E-mail address, password hash, lists, and records of sign-ins and changes for row (l). No location, no contacts, no advertising data | R10 |
| (h) | Essential functions stay available, also after an incident | Yes | Offline use, rate limits, daily backups. **Open:** the last restore test failed | R7 |
| (i) | Little impact on other devices and networks | Yes | Waiting time between retries, switch to pause sync | R8 |
| (j) | Limited attack surface | Yes | One API, no admin interface on the internet, only the permissions the app needs | R2 |
| (k) | Reduced impact of an incident | Yes | App sandbox, API account with limited database rights, keys can be replaced within an hour | R2, R5, R6 |
| (l) | Recording and monitoring, with opt-out | Yes | The app shows sign-ins and changes to shared lists; users can turn this log off | R1 |
| (m) | Permanent removal of data, secure transfer | Partly | "Delete account and data" removes the data and settings from phone and server, and from backups after 30 days. **Secure transfer does not apply:** the product has no export to other products or systems. If we add one, this row changes | R10 |

### 5. Vulnerability handling (Annex I Part II)

| Point | Requirement, in short | How we apply it |
|---|---|---|
| (1) | Components and vulnerabilities, SBOM | [SBOM](cra-sbom.md) for each app and the backend, kept with the release, and a list of known vulnerabilities with our decisions |
| (2) | Fixes without delay, separate from new features where feasible | Our own targets; the CRA says "without delay" and sets no number of days. Actively exploited: at once, and see the [24-hour early warning](cra-24-hour-early-warning.md). Backend flaws that can be reached from the internet: within 48 hours. Others: critical within 7 days, high within 30. Security fixes go out as their own release |
| (3) | Regular tests and reviews | Nightly scan, permission tests in every build, external test once a year |
| (4) | Information about fixed vulnerabilities | Security page: the vulnerability, affected versions, impact, severity, what to do |
| (5) | Coordinated vulnerability disclosure policy | Published on our website; each report is logged with its dates |
| (6) | Contact address for reports | In the app, on the website and in [`security.txt`](security-txt.md) |
| (7) | Secure distribution of updates | Signed updates through the app stores |
| (8) | Free security updates without delay, with a message | For all users, also without a paid plan, with a notice in the app |

### 6. Result

- **Highest risks left:** R2, R5, R6 and R11, medium (3).
- **Open before release:** repeat the restore test of the backups (developer, by 21 January 2028). Until it passes, row (h) is not done.
- **Decision:** not ready for release. Owner, 10 January 2028.

## Empty template

Copy this into a file next to your technical documentation. Read the text of [Annex I](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) before you fill in the requirements; the names here are short summaries.

```markdown
# Cybersecurity risk assessment: PRODUCT, VERSION

Keep it out of public repositories, unless it has to be public (Article 32(5)): it lists your weak points.

Date and version of this assessment:
Prepared by / approved by:
Next review by:

## 1. Product and use
- Intended purpose:
- Users:
- Reasonably foreseeable use beyond that:
- Reasonably foreseeable misuse:
- Conditions of use (devices, networks, who has physical access):
- Expected time in use:
- Parts and connections, including our own backend:
- Differences between platforms:
- Services from others:

## 2. Assets
| Asset | Where it is | What must not happen |
|---|---|---|
|  |  |  |

## 3. Risks (L = likelihood, I = impact, 1 to 3)
| No. | What could happen | L × I before | Measures | L × I after |
|---|---|---|---|---|
| R1 |  |  |  |  |

Remaining risks (number, why the measures are enough, who decided, date, when we look again):

## 4. Requirements for the product (Annex I Part I)
Point (1), level of security based on the risks:

| Point (2) | Applies (yes, partly, no) | How we implement it, or why it does not apply | Risks |
|---|---|---|---|
| (a) No known exploitable vulnerabilities |  |  |  |
| (b) Secure by default, reset possible |  |  |  |
| (c) Security updates, automatic where applicable |  |  |  |
| (d) Protection from unauthorised access, reports of it |  |  |  |
| (e) Confidentiality of data |  |  |  |
| (f) Integrity of data, commands, programs, configuration |  |  |  |
| (g) Only necessary data |  |  |  |
| (h) Essential functions stay available, also after an incident |  |  |  |
| (i) Little impact on other devices and networks |  |  |  |
| (j) Limited attack surface |  |  |  |
| (k) Reduced impact of an incident |  |  |  |
| (l) Recording and monitoring, with opt-out |  |  |  |
| (m) Permanent removal of data, secure transfer |  |  |  |

## 5. Vulnerability handling (Annex I Part II)
| Point | How we apply it |
|---|---|
| (1) Components and vulnerabilities, SBOM |  |
| (2) Fixes without delay, separate from new features where feasible |  |
| (3) Regular tests and reviews |  |
| (4) Information about fixed vulnerabilities |  |
| (5) Coordinated vulnerability disclosure policy |  |
| (6) Contact address for reports |  |
| (7) Secure distribution of updates |  |
| (8) Free security updates without delay, with a message |  |

## 6. Result
- Highest risk left:
- Open before release (action, who, date):
- Decision (ready or not, who, date):
- Changes since the last version (date, reason, what changed):
```

## Checklist

- [ ] Include your own backend, your build and store accounts, and the libraries you use. You exercise due diligence with components from others (Article 13(5)).
- [ ] Rate each risk before and after your measures, and write down why what is left is sufficiently addressed.
- [ ] Add known or foreseeable significant risks to the user information (Annex II, point 5).
- [ ] Store the assessment with the technical documentation. You keep that for at least 10 years after the product is placed on the market, or for the support period if that is longer (Article 13(13)).
- [ ] Before an update with new features, check whether it adds a risk that is not covered yet. It may then be a [substantial modification](cra-ios-android-app.md#what-about-apps-i-released-before-december-2027) (Article 3(30)).

## How Hullmark can help

[Hullmark](https://github.com/hullmark/hullmark) is an open-source command-line tool that helps you prepare. It does not write the risk assessment: the risks, ratings and reasons are yours. [`hullmark vulns`](../commands/vulns.md) lists known vulnerabilities in the components of your SBOM, which is one source for risks such as R5. [`hullmark check`](../commands/check.md) asks about the assessment and the requirements of Annex I and lists the gaps; it supports self-assessment. There are [binaries for Linux and Windows](../../README.md#install). On macOS, [build from source](../../README.md#build-from-source).

## Sources

- **CRA:** [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng), the legal text: Articles 3, 13, 32, 69 and 71, Annexes I, II and VII, recitals 54 and 55.
- **Guidance:** [Commission guidance C/2026/6013](https://data.europa.eu/eli/C/2026/6013/oj), points 156 to 177. Not legally binding.

---

Updated on 30 December 2026. Sources last checked on 30 December 2026.

**Disclaimer:** This guide is not legal advice and not a certification. A filled-in template does not by itself show that a product meets the Regulation. For a decision about a specific product, read the sources or ask a lawyer.
