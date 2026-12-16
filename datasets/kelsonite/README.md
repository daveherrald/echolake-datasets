# Kelsonite datasets

One fictional organization, one working week of telemetry, five datasets. Kelsonite Components is a
180-person precision-components manufacturer that does not exist. Its week of Squid proxy and Office
365 message trace activity is generated once and shipped five times, each copy carrying exactly one
planted case, one entry-point Sigma rule, and one expected disposition. Everything is synthetic, and
every external address is RFC 5737 documentation space.

The split is deliberate. An investigation exercise, human or automated, starts from one alert and
ends in one verdict, so each dataset holds one alert's worth of story and the full week of ordinary
traffic around it. The five datasets differ from one another only by the case they carry: 46,719 proxy
lines and 2,002 trace rows are byte-identical across all of them, and diffing any two yields exactly
one case's events. Scoring is unambiguous, each dataset can be versioned on its own, and distractors
are something you add on purpose rather than something that comes with the packaging.

## Datasets

| Directory | Case | Entry rule fires on | Disposition | Events |
|---|---|---|---|---|
| [kelsonite-enrollment-phish/](kelsonite-enrollment-phish/) | Credential phish themed as the company's real open-enrollment week: a reconnaissance message to HR, a nine-recipient wave, one credential submission eleven minutes before the proxy blocks the domain, a second wave that reuses the message id | proxy | true-positive | 48,755 |
| [kelsonite-cad-plugin-installer/](kelsonite-cad-plugin-installer/) | A process engineer fetches a CAD plug-in installer over plain HTTP from a look-alike of the vendor after reading a forum thread | proxy | inconclusive | 48,727 |
| [kelsonite-drawing-package-download/](kelsonite-drawing-package-download/) | A CNC programmer pulls a 47 MB customer drawing package four times from a shared file-transfer edge with a bad reputation | proxy | benign-positive | 48,728 |
| [kelsonite-workbook-to-webmail/](kelsonite-workbook-to-webmail/) | A financial analyst forwards the quarter-close workbook to personal webmail during the close, then tries a personal storage site | message trace | inconclusive | 48,807 |
| [kelsonite-remittance-change-invoice/](kelsonite-remittance-change-invoice/) | A supplier invoice announcing new remittance details arrives through an outsourced receivables relay with an SPF soft fail | message trace | inconclusive | 48,723 |

Each dataset README has the scenario, the timeline, the rule, and the case notes. This page holds
what they share.

## Storage and versioning

GitHub carries the manifests, generator, rules, samples, and supporting material. The ten replay
payloads are published in the public
[Hugging Face dataset repository](https://huggingface.co/datasets/daveherrald/echolake-kelsonite)
under release tag
[`kelsonite-family-v1.0.0`](https://huggingface.co/datasets/daveherrald/echolake-kelsonite/tree/kelsonite-family-v1.0.0).
The manifests use the full immutable Hugging Face commit rather than `main` or the tag, then verify
each downloaded file against its authored SHA-256 checksum. Running the generator recreates the same
payloads under each dataset's ignored `data/` directory for local development.

## What every dataset carries

Two replay sources and four kinds of supporting files.

| Path | Contents |
|---|---|
| Hugging Face `squid_access.log.gz` | Squid native access log from the proxy KC-PRX01, one request per line, epoch timestamp first, sourcetype `squid:access`. |
| Hugging Face `o365_message_trace.csv.gz` | Office 365 message trace export for the tenant, one row per recipient, sourcetype `o365:reporting:messagetrace`. |
| `samples/mail/*.eml` | Raw messages with the headers Exchange Online stamps on inbound mail. Three ship with every dataset (a supplier newsletter through an email service provider, the ERP system's notice, and a quarantined spoof of the COO); the phish and the remittance datasets add their own. |
| `environment/` | `roster.csv`, `hosts.csv`, and the naming, addressing, and working-hour conventions. |
| `osint/lookups.json` | Registration, DNS, passive DNS, hosting, and dated reputation for the invented domains and addresses that matter to that dataset. The hosts do not exist, so live lookups cannot answer for them. The file holds only what a lookup would return; the osint README beside it says what each entry is for. |
| `rules/sigma/` | The one entry-point rule, a pySigma pipeline mapping the two logsources to source names, and conversions to Splunk, Loki, and Lucene. |
| `build.json` | Per-file counts, distribution checks, SHA-256 values, and the address plan from the build that produced the files. |

The background week is the same in all five. HR announces open enrollment to all staff on Monday,
IT announces a web filter category feed update on Wednesday, the COO sends quarterly results on
Thursday. A supplier newsletter arrives through an email service provider, the ERP system sends a
purchase-order notice, a spoof of the COO is quarantined by the tenant's DMARC policy, and a search
toolbar on one operations workstation calls home every five minutes all week, allowed for forty
minutes on Monday morning before the adware category caught it. None of these is a case. They are the
ordinary things an analyst compares a finding against, and they are in every dataset so that the
comparison is always available.

## Environment

Kelsonite Components runs Active Directory domain `kelsonite.local` and mail domain `kelsonite.com`
on Microsoft 365, keeping America/Chicago hours, so workdays run roughly 12:30 to 22:30 UTC.
Workstations are named by department prefix and sequence number (`FIN-WS03`, `ENG-WS02`); servers
carry a `KC-` prefix and a role (`KC-PRX01`, `KC-DC01`). Logins are first initial plus last name.
Three IT accounts are administrators. There are 30 hosts, 23 of them workstations, 27 of which appear
in the proxy log; 23 human accounts and 4 service accounts.

Web egress for 10.40.0.0/16 is the Squid proxy KC-PRX01 at 10.40.10.8:3128, integrated with Active
Directory, so workstation requests carry `login@KELSONITE.LOCAL` and server requests carry `-`.
Policy denies the streaming, webmail, social, personal-storage, adware, and newly-seen categories. A
category feed update landed on the proxy at 14:05 UTC on Thursday 2026-10-22. Mail is an Exchange
Online tenant with a DMARC reject policy on the domain. There is no endpoint, flow, or authentication
telemetry in this version of the family.

## Data sources

| File | Sourcetype | Events | Shape |
|---|---|---|---|
| `squid_access.log.gz` | `squid:access` | 46,719 background lines plus the case | `%ts.%03tu %6tr %>a %Ss/%03>Hs %<st %rm %ru %[un %Sh/%<a %mt`. About 90% CONNECT tunnels, 9% clear-text GET, 4% denied by policy, about 1,060 distinct destinations, 27 clients. The duration column is right-aligned in six characters, so `cut -d' '` field numbers shift when the duration is short; use `awk`. |
| `o365_message_trace.csv.gz` | `o365:reporting:messagetrace` | 2,002 background rows plus the case | Columns: timestamp, Received, SenderAddress, RecipientAddress, Subject, Status, ToIP, FromIP, Size, MessageId, MessageTraceId, Organization, Index. `FromIP` is set on inbound rows and blank on outbound, `ToIP` the reverse, both blank on internal rows. Distribution-list sends appear as one `Expanded` row followed by one `Delivered` row per member with the same MessageId. Statuses present: Delivered, Failed, FilteredAsSpam, Quarantined, Pending, Expanded. |

Monday 2026-10-19 00:06 UTC to Friday 2026-10-23 23:51 UTC in every dataset.

Background traffic is what a manufacturer of this size produces: Microsoft 365 sessions and
telemetry on every workstation, Windows update and certificate-status fetches, the ERP vendor's portal
and API, the CAD vendor's licensing service, suppliers, carriers, search, news, developer sites on the
IT and developer workstations, and a long tail of one-off destinations behind shared CDN addresses.
Ten people try a blocked streaming, webmail, or social site most days, which is what makes the blocked
list noisy. Servers reach the proxy on their own schedules. Mail background is internal threads by
department with replies and forwards, suppliers and customers writing in, SaaS notifications,
newsletters, commodity spam with its filter verdicts, outbound correspondence, and a few bounces.
About 89% of rows originate inside the organization.

## Verification

Every entry rule was applied to every dataset by a script equivalent to the rule's detection block.
Each rule matches only in its own dataset, and only the planted lines.

| Dataset | brand look-alike | installer over HTTP | large archive | large outbound to webmail | remittance change |
|---|---|---|---|---|---|
| kelsonite-enrollment-phish | 16 | 0 | 0 | 0 | 0 |
| kelsonite-cad-plugin-installer | 0 | 2 | 0 | 0 | 0 |
| kelsonite-drawing-package-download | 0 | 0 | 2 | 0 | 0 |
| kelsonite-workbook-to-webmail | 0 | 0 | 0 | 1 | 0 |
| kelsonite-remittance-change-invoice | 0 | 0 | 0 | 0 | 1 |

`sigma check` is clean on all five rules (sigma-cli 3.1.0, pySigma 1.5.1). Each manifest passes the
repository validator. `python scripts/verify_remote_payloads.py datasets/kelsonite` downloads the
commit-pinned payloads and verifies all ten SHA-256 values. `build.json` records the generated event
counts and file hashes.

## How the datasets were built

`generator/generate.py` (Python 3.10 or newer, standard library only) holds the organization
(roster, hosts, addressing, working hours, department browsing mixes), a catalog of external
destinations with categories and proxy policy, the mail population (suppliers, customers, SaaS
senders, newsletters, spam), the week's shared messages, and the five planted sequences, each written
out explicitly with its timestamps.

```
cd datasets/kelsonite
python3 generator/generate.py                                   # all five datasets
python3 generator/generate.py --dataset kelsonite-enrollment-phish
python3 generator/generate.py --composite --out /tmp/kelsonite-week   # the whole week, every case
```

Output is deterministic for a seed (default 20261022) and generator version: the background is
generated first from one stream, each planted block draws from its own stream, external addresses
are assigned in a fixed order before anything is generated, and the gzip members carry a zero mtime.
A rebuild therefore reproduces every file byte for byte, and `build.json` records the SHA-256 values
to compare against. The composite is for human practice and scope-discipline exercises, where
several storylines in one catalog is the point; it ships no manifest and is not a dataset in this
repository.

Shape targets were set from how analysts work these two sources: enough volume that aggregation is
necessary, a long tail of rare destinations, a policy-dominated blocked list, a mail population where
one external sender fanning out to several recipients is visible against internal chatter, and
findings that a top-N view hides and a rare-values view exposes. No real log data was used as input.
The cases follow common investigation-methodology patterns: a finding that is what it looks like, a
finding with an innocent explanation that must be found rather than assumed, and findings that the
available evidence cannot settle.

## Replay

```
echolake echo --dataset local:./datasets/kelsonite/kelsonite-enrollment-phish --output ./echoed
```

The engine shifts the Squid epoch timestamps in place and the message trace's `timestamp` and
`Received` columns, keeping the relative timing of every line. Timestamps inside the message samples
are not touched; the samples are not replay inputs. With the default `prevent_future` the latest
event lands at the moment of replay.

## Known limitations

- No endpoint telemetry. Whether the CAD installer ran, what the phish attachment did when opened, and what a captured credential was used for are outside this version. The inconclusive dispositions are honest for this evidence; a later version adding Windows event logs, flow data, and sensor alerts is intended to resolve them.
- No authentication logs, so credential use after the phish is not observable.
- The message trace has no body, attachment names, or links; those live only in the samples.
- Background traffic follows per-department mixes and bursty session timing, not recorded human behavior. It is adequate for prevalence, baseline, and aggregation questions and will not survive a statistical comparison with a real proxy log.
- Squid error-page byte counts, tunnel durations, and update-package sizes are drawn from plausible ranges rather than measured distributions.
- The message trace carries a `timestamp` column equal to `Received` because the replay engine keys on it. Native exports do not have that column.
- Public destinations in the background (Microsoft 365 endpoints, update hosts, major sites) are real names resolved to documentation-space addresses. The invented domains did not resolve in public DNS on 2026-11-05 and are not claimed to stay that way.

## License

CC0 1.0 Universal. Kelsonite Components, its staff, suppliers, customers, and every domain and address
that is not a well-known public service are fictional. Resemblance to real organizations or people is
unintended.
