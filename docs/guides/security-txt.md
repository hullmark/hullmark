# security.txt: an example, how to publish it, common mistakes

This guide shows how to write, publish and check a `security.txt`, and what it does and does not cover under the EU Cyber Resilience Act (CRA). It is not legal advice.

## Short answer

`security.txt` is a small text file on your website that tells people where to report a security vulnerability. The format is defined in [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116). Two fields are required, `Contact` and `Expires`:

```text
Contact: mailto:security@example.com
Contact: https://example.com/security#report
Expires: 2027-12-29T00:00:00Z
Policy: https://example.com/security
Preferred-Languages: en, de
Canonical: https://example.com/.well-known/security.txt
```

Replace every value with your own, and publish the file at `https://<your domain>/.well-known/security.txt`.

The CRA does not mention `security.txt`. It asks manufacturers for a contact address for vulnerability reports, a disclosure policy and a single point of contact for users. The file helps with the first and links to the second. It does not replace the third.†

† marks **our reading**: a conclusion the sources do not state directly.

## What does the CRA ask for?

If the CRA [applies to your product](cra-ios-android-app.md):

| What | In short | Source |
|---|---|---|
| Contact address | Make it easy to share information about possible vulnerabilities in your product and in the components in it. This includes a contact address for reports. | Annex I Part II, point 6 |
| Disclosure policy | Put a coordinated vulnerability disclosure policy in place and enforce it. | Annex I Part II, point 5; Article 13(8) |
| Single point of contact | Users can reach you directly and rapidly, also to report vulnerabilities. They can easily identify it and choose how to contact you, and it is not limited to automated tools. | Article 13(17) |
| User information | Name the single point of contact, and say where to find the policy. | Annex II, point 2 |
| Technical documentation | Include the policy, and evidence that you provide the contact address. | Annex VII, point 2(b) |

These duties apply from 11 December 2027. A product placed on the market before that date is covered only if you substantially modify it from then on (Articles 69(2) and 71(2)). A contact is useful now: [reporting](cra-24-hour-early-warning.md) of actively exploited vulnerabilities already applies, and a message from outside can be the first sign of one.

**Can one address do all of this?** We see nothing against using the same address for researchers and users.† But most users never look for a `security.txt`. Show the contact in the app, in the manual or on your support page too. Offer more than one way to reach you, for example e-mail and a form.† If you use a chatbot, also offer a phone number or another digital contact, such as an e-mail address (recital 63).

## How do I create the file?

**1. Choose the contact.** Use an address that does not depend on one person, such as `security@` your domain, and make sure someone reads it during holidays.

**2. Create the drafts.** [`hullmark init`](../commands/init.md) writes a `security.txt` and a `SECURITY.md`, a draft of the disclosure policy. Without Hullmark, copy the example above.

```console
$ hullmark init --contact mailto:security@example.com --policy-url https://example.com/security --canonical https://example.com/.well-known/security.txt --languages en,de --support-until 2032-12
wrote SECURITY.md
wrote .well-known/security.txt
6 placeholders to fill in: search for "[REPLACE:"
A "Support period" section for your README:

## Support period

We provide security updates for this product until at least
the end of December 2032. See [SECURITY.md](SECURITY.md) for the supported
versions and how to report a vulnerability.
```

`init` sets `Expires` to 364 days after today. The [support period guide](cra-support-period.md) helps you choose the date for `--support-until`.

**3. Fill in the rest.** Here, all 6 placeholders are in `SECURITY.md`: your versions and response times. Promise only times you can keep. In `security.txt`, delete the comment lines at the top once you have reviewed it.

| Field | Required | What to write |
|---|---|---|
| `Contact` | Yes | A `mailto:`, `tel:` or `https://` address. One per line, the preferred one first. |
| `Expires` | Yes, once | Date and time after which the file is out of date. RFC 9116 recommends less than a year ahead. |
| `Policy` | No | Link to your disclosure policy. |
| `Preferred-Languages` | No, at most once | Languages you can read reports in. |
| `Canonical` | No | The address of the file itself. If it is there and does not match, readers should not trust the file. |
| `Encryption` | No | Link to a key for encrypted reports, not the key itself. |
| `Acknowledgments` | No | Link to a page that thanks reporters. |

RFC 9116 says that the file neither grants nor denies permission for security testing (section 5.5). Say in your policy what people may test.

## How do I publish it?

- **Address:** `https://<your domain>/.well-known/security.txt`, over HTTPS, with the content type `text/plain` and UTF-8 (RFC 9116, section 3).
- **Domain:** the file covers only the domain it is on, not its subdomains. It may also cover your products and services (section 3.1). For an app or a device, use the website that you name in the store or the manual,† and list the products in your policy.
- **Policy:** publish the text of `SECURITY.md` at the address in `Policy`.
- **Test it** from outside your network:

  ```sh
  curl -i https://example.com/.well-known/security.txt
  ```

  Look for status 200, `content-type: text/plain` and your text. A web page instead of the text usually means that the server sends its start page for unknown addresses.
- **Send a test message** to every contact, from an account outside your company.
- **Set a reminder** a month before `Expires`. Then check every line, set a new date and publish the file again.

Some website tools skip folders that start with a dot. Jekyll, for example, leaves them out by default; add `include: [".well-known"]` to its [configuration](https://jekyllrb.com/docs/configuration/options/).

## Should I sign it?

RFC 9116 recommends an OpenPGP signature, but does not require it (section 2.3). It helps people notice a changed file, if they know and trust your key. If you do not use OpenPGP yet, publish the unsigned file first and keep it up to date.†

To sign it with [GnuPG](https://gnupg.org), first set `Canonical` and finish all changes. Then run these in the folder of the file:

```sh
gpg --clearsign security.txt
mv security.txt.asc security.txt
gpg --verify security.txt
```

The first command writes the signed text to `security.txt.asc`, and the second replaces your file with it. `gpg --verify` should print `Good signature`. Any later change breaks the signature, also a new `Expires` date: edit the unsigned text and sign again. Publish your public key on your website.

## How do I check it?

[`hullmark check`](../commands/check.md) looks for the file in your project folder, not on your website. If you only want the file checks, create an answers file and leave the questions unanswered:

```console
$ hullmark check --init-answers answers.toml
wrote answers.toml
$ hullmark check --answers answers.toml --no-report
[...]
  vuln.contact: Vulnerability contact and single point of contact (found .well-known/security.txt)
[...]
```

`[...]` marks lines left out. "Found" means that the file is there and passed the format checks. If the date has passed, the same item is a gap:

```text
  [high] vuln.contact: Vulnerability contact and single point of contact
      .well-known/security.txt: line 2: the Expires date has passed
```

What `check` does not see:

- whether someone reads the messages, and whether your users can find the contact. That is what Article 13(17) is about;
- whether an OpenPGP signature is valid. Version 0.1.0 does not check the fields of a signed file either, so run `check` before you sign;
- whether the published file is the same as the one in your project.

## Common mistakes

| Mistake | What to do |
|---|---|
| `Contact` is empty, or still has a `[REPLACE: ...]` placeholder | Fill it in. Also look for `mailto:` with nothing after it: version 0.1.0 of Hullmark does not notice that. |
| `Contact: security@example.com` | Add `mailto:` in front. |
| `http://` links | Use `https://`. |
| Two addresses in one `Contact` line | Write one line for each. |
| `Expires` has passed | Check every line, then set a new date. Readers should not use an expired file. |
| `Expires` is only a date, such as `2027-12-29` | Add the time and zone: `2027-12-29T00:00:00Z`. |
| `Expires` is many years ahead | Use less than a year, so that you check the file regularly. |
| The file is saved as UTF-16 or with a byte order mark | Save it as UTF-8 without BOM. Windows PowerShell 5.1 writes UTF-16 with `>`. |
| The file is only in your source code | Publish it on your website. |
| The contact is a public issue tracker | Use a private channel, so that a vulnerability is not public before you have a fix. |

## Checklist

- [ ] Set up a contact address that at least two people can read, if you are more than one.
- [ ] Create `security.txt` and the disclosure policy, and replace all placeholders.
- [ ] Run `hullmark check`, or compare the file with the table of mistakes.
- [ ] Publish both, open the addresses from outside and send a test message.
- [ ] Name the contact and the address of the policy in the app or manual (Article 13(17); Annex II, point 2).
- [ ] Put the policy and evidence of the contact address, for example a dated copy of the page,† into the technical documentation (Annex VII, point 2(b)).
- [ ] Set a reminder a month before `Expires`.

## How Hullmark can help

[Hullmark](https://github.com/hullmark/hullmark) is an open-source command-line tool that helps you prepare. `hullmark init` drafts the two files, and `hullmark check` looks for common mistakes in them. It does not publish anything, answer reports or decide whether your contact is sufficient. There are [binaries for Linux and Windows](../../README.md#install). On macOS, [build from source](../../README.md#build-from-source).

## Sources

- **CRA:** [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng), the legal text: Articles 13(8), 13(17), 69(2) and 71(2), Annex I Part II, Annexes II and VII, recital 63.
- **RFC 9116:** [A File Format to Aid in Security Vulnerability Disclosure](https://www.rfc-editor.org/rfc/rfc9116), April 2022.

---

Updated on 30 December 2026. Sources last checked on 30 December 2026. Commands tested with Hullmark 0.1.0.

**Disclaimer:** This guide is not legal advice and not a certification. It does not say whether the CRA applies to your product or whether your contact is sufficient. For a decision about a specific product, read the sources or ask a lawyer.
