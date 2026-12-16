# kelsonite-enrollment-phish

One working week of web proxy and mail transaction telemetry from Kelsonite Components, a fictional
180-person precision-components manufacturer, with one attack chain inside ordinary traffic. The week
is open-enrollment week, and someone outside the company knows it.

This is one of five Kelsonite datasets that share the same background week; the family README at
[`../README.md`](../README.md) describes the organization, the two sources and their line shapes, the
background, the shared message samples, the generator, replay, and the limitations common to all
five. This page covers the case.

## What it is

- 48,755 events: 46,736 Squid access-log lines and 2,019 message trace rows, Monday 2026-10-19 00:06 UTC to Friday 2026-10-23 23:51 UTC.
- One case, `enrollment-phish`, expected disposition true-positive, modeled as a six-stage attack flow in `attack_flow.json`.
- One entry-point Sigma rule on the proxy log, `kelsonite_proxy_brand_lookalike_request.yml`, which first fires at 13:52:10 UTC on Thursday.
- Four raw message samples with full headers (the three shared with every Kelsonite dataset plus wave two of the phish), a staff roster and host inventory, and canned lookups for the two attacker domains, their address, the company's own domain, the real benefits vendor, and the shared background infrastructure.

## Scenario

HR announces on Monday that open enrollment begins the following week through the company's real
benefits vendor. On Tuesday a message from `support@kc-enrollment-support.com` asks the two HR
mailboxes to confirm their enrollment contact; one of them opens the link once. On Thursday at 13:47
UTC, nine people in finance, HR, operations, sales, and the executive office receive an enrollment
notice from `hr-enrollment@kelsonite-benefits-portal.com`, a domain registered four days earlier on
the same virtual private server as Tuesday's sender. SPF, DKIM, and DMARC all pass, because the sender
owns the domain. The HR manager opens the page for five seconds and closes it. The senior accountant
opens it at 13:58:41, fetches the favicon in clear text, submits the form at 13:59:02, and is
redirected toward a second-stage host.

At 14:05 UTC the proxy's category feed update classifies the domain as phishing. From then on every
request to it is denied, including the second-stage host twice in one second, five retries from the
open tab, and an accounts-payable clerk's click at 14:21 over HTTPS and in clear text. An analyst who
greps the domain sees mostly denials and can conclude the block worked. The first six lines say
otherwise. On Friday at 12:15 UTC a final-notice variant with an HTML attachment reaches six more
people, and its Message-ID is the one Thursday's wave used.

## Timeline

Times are UTC. Flow IDs are the stage identifiers in `attack_flow.json`.

| Flow | Time | Event | Evidence | ATT&CK |
|---|---|---|---|---|
| S1 | 2026-10-12 to 2026-10-21 | Two look-alike domains registered through a low-cost registrar, both on VPS 203.0.113.77, with a mail server, a certificate, and a free-webmail reply address | `osint/lookups.json` | T1583.001, T1583.003, T1585.002 |
| | Mon 13:05 | HR's real all-staff announcement about open enrollment (23 Delivered rows after one Expanded row) | trace | |
| S2 | Tue 15:48:02 | Reconnaissance message from `support@kc-enrollment-support.com` to both HR mailboxes; HR-WS02 opens the link at 16:03:41 | trace rows, proxy `HIER_DIRECT/203.0.113.77` | T1598.003 |
| | Wed 14:02 | IT all-staff notice about a web filter category feed update this week | trace | |
| S3 | Thu 13:47:01 | Wave one to nine recipients, one Message-ID; seven Delivered, one Quarantined, one FilteredAsSpam | trace | T1566.002 |
| S4 | Thu 13:52:10 | HR-WS01 opens the page (one tunnel, 4.1 KB, five seconds). The entry rule fires here. | proxy | T1204.001 |
| S4 | Thu 13:58:41 to 13:59:31 | FIN-WS03 opens the page, fetches the favicon in clear text, submits the form, and gets the redirect; all allowed, domain still uncategorized | proxy | T1056.003 |
| | Thu 14:05 | Category feed update lands on KC-PRX01 | `osint/lookups.json`, web_category | |
| S5 | Thu 14:10:33 | `cdn-assets.kelsonite-benefits-portal.com` denied twice in the same second from FIN-WS03; five tab retries over the next ten minutes | proxy | T1204.001 |
| S5 | Thu 14:21:05 to 14:23:48 | FIN-WS04 click denied over HTTPS and in clear text | proxy | |
| S6 | Fri 12:15:33 | Wave two to six new recipients with `Enrollment_Form_2027.htm`, same Message-ID; four Delivered, two Quarantined | trace, `samples/mail/msg-20261023-kelsonite-benefits-portal.eml` | T1566.001 |

## MITRE ATT&CK coverage

| Tactic | Techniques |
|---|---|
| Resource Development | T1583.001 Acquire Infrastructure: Domains, T1583.003 Virtual Private Server, T1585.002 Establish Accounts: Email Accounts |
| Reconnaissance | T1598.003 Phishing for Information: Spearphishing Link |
| Initial Access | T1566.002 Spearphishing Link, T1566.001 Spearphishing Attachment |
| Execution | T1204.001 User Execution: Malicious Link, T1204.002 Malicious File |
| Credential Access, Collection | T1056.003 Input Capture: Web Portal Capture |

## Detection rule

| Rule | Log | Level | Matches in this dataset |
|---|---|---|---|
| `rules/sigma/kelsonite_proxy_brand_lookalike_request.yml` | proxy | high | 16: 14 on the apex domain and 2 on the second-stage host, first at 13:52:10 UTC from HR-WS01, last at 14:23:48 from FIN-WS04 |

The rule matches any request to a host containing the organization's brand that is not one of its own
domains or sanctioned vendor tenants. It matches nothing in the background and nothing in the other
four Kelsonite datasets. Conversions and the pipeline are under `rules/sigma/`.

## Investigation notes

- The proxy user field is populated, so client address and account can be checked against each other and against the roster.
- `HIER_DIRECT/<ip>` is the resolved origin address. Pivoting on 203.0.113.77 across the week finds Tuesday's reconnaissance domain before Thursday's phishing domain, and the trace's FromIP column finds both messages.
- Sorting the blocked list by count puts the toolbar, streaming, and webmail hosts on top. Sorting it ascending puts the phishing hosts near the bottom with eight and two hits. Both sorts are needed.
- `TCP_DENIED` with a `HIER_NONE/-` peer means the proxy refused the request; the server was never contacted. The six allowed lines before 14:05 are the ones that matter.
- The trace is one row per recipient. Count distinct MessageId values, not rows, to count messages; the same MessageId on two different days with two different subjects is the campaign's tell.
- Quarantined and FilteredAsSpam rows still carry the sender, subject, and FromIP. The tenant's verdict does not remove the message from the investigation.
- For the message sample, read Received headers bottom-up, then compare From with Return-Path and Reply-To, then Authentication-Results. A pass on all three checks says the sender controls the sending domain, not that the sending domain is the one it resembles. The quarantined COO spoof in the shared samples is the contrast: it fails DMARC and is caught; the look-alike passes and is not.
- `osint/lookups.json` carries dated reputation entries. The phishing domain was clean when the first click happened and flagged by four vendors six hours later; a lookup made during triage and a lookup made the next morning disagree, and both are correct for their moment.
- Scope is nine wave-one and six wave-two recipients. One account submitted credentials; two others opened the page without submitting. Use of the captured credential is outside this dataset's telemetry.

## Scenario metadata and attack flow

`dataset.yaml` declares the entities (the organization, the operator, the two attacker sites, four
workstations, the proxy, four accounts), the observables (domains, address, sender addresses,
reply-to, three email messages, the attachment, the landing URL, host addresses, and the entry-point
rule), the six-stage kill chain, and the one case with its disposition and the benign explanations an
investigator will be tempted by. `attack_flow.json` is built from the manifest with `echolake
build-attack-flow` (127 STIX 2.1 objects, 9 attack actions).

## Known limitations

No authentication logs, so credential use after the phish is not observable, and no endpoint
telemetry, so what the HTML attachment did when opened is not either. The family README lists the
limitations shared by all five datasets.

## Replay and rebuild

```
echolake echo --dataset local:./datasets/kelsonite/kelsonite-enrollment-phish --output ./echoed
```

Replay downloads the commit-pinned Hugging Face payloads and checks their SHA-256 values. To rebuild
the ignored local payloads, run `cd datasets/kelsonite && python3 generator/generate.py --dataset kelsonite-enrollment-phish`.

CC0 1.0 Universal. Everything here is fictional; see the family README.
