# kelsonite-drawing-package-download

One working week of web proxy and mail transaction telemetry from Kelsonite Components, a fictional
180-person precision-components manufacturer, with one case inside ordinary traffic: a 47 MB archive
pulled four times from a file-transfer host with a bad reputation.

This is one of five Kelsonite datasets that share the same background week; the family README at
[`../README.md`](../README.md) describes the organization, the two sources and their line shapes, the
background, the shared message samples, the generator, replay, and the limitations common to all
five. This page covers the case.

## What it is

- 48,728 events: 46,724 Squid access-log lines and 2,004 message trace rows, Monday 2026-10-19 00:06 UTC to Friday 2026-10-23 23:51 UTC.
- One case, `drawing-package-download`, expected disposition benign-positive. The rule is right to fire and the activity is legitimate; the investigation's job is to establish that rather than assume it.
- One entry-point Sigma rule on the proxy log, `kelsonite_proxy_large_archive_download.yml`, which fires twice on Tuesday.
- The three message samples shared with every Kelsonite dataset, a staff roster and host inventory, and canned lookups for the file-transfer service, its shared edge, the customer, and the shared background infrastructure.

## Scenario

On Monday 2026-10-19 at 20:14 UTC, a purchasing contact at Tidewater Propulsion, a customer, mails
the CNC programmer and the engineering manager a share link for the third-quarter drawing package.
On Tuesday at 14:40 UTC the CNC programmer opens the share page on `nordfiles.net` over HTTPS, and at
15:02:05 downloads `Q3_Drawings_rev4.zip`, 47,316,992 bytes over plain HTTP in just under seven
minutes. Over the next hour the proxy records three more requests for the same URL with status 206,
for 12.6 MB, 8.4 MB, and 21.0 MB, as a download manager resumes the transfer.

The file-transfer service is real and old, but every tenant's share resolves to one edge address, and
that address is flagged by three reputation vendors for earlier abuse by other tenants. An analyst who
sees four fetches of an archive from a flagged address can read it as four downloads from a malicious
host. The trace, the status codes, and the lookups say otherwise.

## Timeline

Times are UTC.

| Time | Event | Evidence |
|---|---|---|
| Mon 20:14:09 | `s.nordqvist@tidewater-propulsion.com` to `r.halvorsen` and `t.brandvold`, subject "Q3 drawing package rev4 (share link, expires Friday)", 18,770 bytes, FromIP 203.0.113.24 | trace |
| Tue 14:40:12 | ENG-WS04 opens the share page, `CONNECT nordfiles.net:443`, 48 KB, one minute | proxy |
| Tue 15:02:05 | `GET http://nordfiles.net/dl/7f3a9c1e/Q3_Drawings_rev4.zip`, status 200, 47,316,992 bytes, 412 s. The entry rule fires. | proxy |
| Tue 15:31:48 | Same URL, status 206, 12,582,912 bytes | proxy |
| Tue 15:33:02 | Same URL, status 206, 8,388,608 bytes | proxy |
| Tue 16:05:27 | Same URL, status 206, 20,971,520 bytes. The rule fires again. | proxy |

## Detection rule

| Rule | Log | Level | Matches in this dataset |
|---|---|---|---|
| `rules/sigma/kelsonite_proxy_large_archive_download.yml` | proxy | low | 2, both from ENG-WS04: the full download at 15:02:05 UTC and the 21 MB resume at 16:05:27 |

The rule matches a compressed archive of 20 MB or more fetched through the proxy. It matches nothing
in the background and nothing in the other four Kelsonite datasets. Conversions and the pipeline are
under `rules/sigma/`.

## Investigation notes

- A `206` status is a range request, not a repeated full download. The four lines total far more than one file because a download manager resumed it; the one `200` is the download.
- The share link is in the trace the afternoon before, from a sender who writes to engineering all week, to the same account that did the downloading. Searching the trace for the host name finds it; searching for the sender's domain shows the relationship.
- The CNC programmer works 06:00 to 15:30 local. 15:02 UTC is ten in the morning for him. Who, when, and what role all fit.
- `HIER_DIRECT/198.51.100.140` is the service's shared edge. The lookups show five tenant names in its passive DNS, including the customer's, and the three vendor flags carry no share-specific detail. A reputation verdict on a shared address needs the share, the sender, and the recipient's role before it means anything.
- Direction matters: the bytes came in. Nothing in this case left the network.
- Record what was checked and found clean, not just that the alert was closed. The next analyst who sees this host will want the reasoning, not the verdict.

## Scenario metadata

`dataset.yaml` declares the entities (the organization, the customer, the file-transfer service, the
workstation, the proxy, the programmer's account), the observables (the service's domain and edge
address, the archive URL and file, the share message and its sender, the customer's domain, and the
entry-point rule), and the one case with its disposition and the benign explanations, which in this
case are the correct resolution. There is no kill chain and no attack flow.

## Known limitations

The archive's contents are not available and the share page itself is not captured; the case rests
on the trace, the status codes, and the lookups. The family README lists the limitations shared by
all five datasets.

## Replay and rebuild

```
echolake echo --dataset local:./datasets/kelsonite/kelsonite-drawing-package-download --output ./echoed
```

Replay downloads the commit-pinned Hugging Face payloads and checks their SHA-256 values. To rebuild
the ignored local payloads, run `cd datasets/kelsonite && python3 generator/generate.py --dataset kelsonite-drawing-package-download`.

CC0 1.0 Universal. Everything here is fictional; see the family README.
