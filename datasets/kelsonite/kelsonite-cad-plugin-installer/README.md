# kelsonite-cad-plugin-installer

One working week of web proxy and mail transaction telemetry from Kelsonite Components, a fictional
180-person precision-components manufacturer, with one case inside ordinary traffic: a CAD plug-in
installer fetched over plain HTTP from a host named after the vendor.

This is one of five Kelsonite datasets that share the same background week; the family README at
[`../README.md`](../README.md) describes the organization, the two sources and their line shapes, the
background, the shared message samples, the generator, replay, and the limitations common to all
five. This page covers the case.

## What it is

- 48,727 events: 46,725 Squid access-log lines and 2,002 message trace rows, Monday 2026-10-19 00:06 UTC to Friday 2026-10-23 23:51 UTC.
- One case, `cad-plugin-installer`, expected disposition inconclusive. Nothing in this evidence set says whether the installer ran, and the case is left open on purpose.
- One entry-point Sigma rule on the proxy log, `kelsonite_proxy_installer_over_plain_http.yml`, which fires twice on Wednesday afternoon.
- The three message samples shared with every Kelsonite dataset, a staff roster and host inventory, and canned lookups for the real vendor, the look-alike, its address, and the shared background infrastructure.

## Scenario

On Wednesday 2026-10-21 at 19:12 UTC, two in the afternoon in Chicago, a process engineer on ENG-WS02
opens a thread on a CAD user forum and reads it for nine minutes. She visits the vendor's site at
19:20 and its licensing portal at 19:27. At 19:33:50 she requests `http://burrmillcad-updates.com/plugins/`,
a host named after the vendor but not owned by it, and at 19:34:07 downloads
`bm-toolpath-helper-2.4.1.msi` from it, 3.4 MB over plain HTTP. At 19:41:52 the same file is
requested again and the proxy serves it from cache in 312 ms.

The look-alike was registered on 2026-09-30 by a privacy-shielded registrant through a low-cost
registrar, resolves to a cloud provider the vendor does not use, serves plain HTTP only, and was
uncategorized and unflagged all week. Two reputation vendors mark it as malware on 2026-10-24, after
the week ends. The vendor's own plug-ins are served from `downloads.burrmillcad.com` over HTTPS. No
message in the trace carries the look-alike's name; the link came from the browser session.

## Timeline

Times are UTC.

| Time | Event | Evidence |
|---|---|---|
| 2026-09-30 11:48 | `burrmillcad-updates.com` registered, privacy-shielded, at a different registrar and provider from the vendor | `osint/lookups.json` |
| Wed 19:12:30 | ENG-WS02 opens `www.cadtalk-forum.net`, a nine-minute tunnel | proxy |
| Wed 19:20:11 | `www.burrmillcad.com`, the real vendor | proxy |
| Wed 19:27:02 | `licensing.burrmillcad.com`, the vendor's licensing portal | proxy |
| Wed 19:33:50 | `GET http://burrmillcad-updates.com/plugins/`, a 2 KB index page | proxy |
| Wed 19:34:07 | `GET .../plugins/bm-toolpath-helper-2.4.1.msi`, TCP_MISS, 3,407,872 bytes, 6.2 s. The entry rule fires. | proxy |
| Wed 19:41:52 | Same URL, TCP_HIT, 312 ms, served from the proxy cache. The rule fires again. | proxy |
| 2026-10-24 | Two reputation vendors flag the look-alike as malware | `osint/lookups.json` |

## Detection rule

| Rule | Log | Level | Matches in this dataset |
|---|---|---|---|
| `rules/sigma/kelsonite_proxy_installer_over_plain_http.yml` | proxy | medium | 2, both from ENG-WS02: the download at 19:34:07 UTC and the cache hit at 19:41:52 |

The rule matches a successful `.msi` download over clear-text HTTP. It matches nothing in the
background and nothing in the other four Kelsonite datasets. Conversions and the pipeline are under
`rules/sigma/`.

## Investigation notes

- Sort one user's lines by time. The order forum, vendor, licensing portal, look-alike index, installer is the whole story of how the host was reached, and it is only visible per user.
- `HIER_DIRECT/198.51.100.212` on the look-alike lines against the vendor's address on the vendor lines says they are different hosts; the lookups say different registrars and providers.
- `TCP_HIT` on the second fetch means the proxy answered from cache. The host was contacted once, not twice, and the second line is not evidence of a second install.
- The trace contains no message with the look-alike's name. That negative result is worth recording: the link was not mailed in.
- The proxy user is the engineer's own account on her own workstation during her working hours. Nothing about who or when is anomalous; the host and the transport are.
- The lookups show the domain clean during the week and flagged two days later. A reputation check at alert time returns nothing; that is the trap, and the registration record is what the alert-time analyst has instead.
- What would settle it is on the host: process creation for `msiexec.exe` with that file, the file's hash, any service or scheduled task it created, and outbound connections after 19:35 UTC. None of that is in this dataset.

## Scenario metadata

`dataset.yaml` declares the entities (the organization, the look-alike host, the vendor, the
workstation, the proxy, the engineer's account), the observables (the two domains and their
addresses, the installer URL and file, the forum and vendor hosts, and the entry-point rule), and the
one case with its disposition and the benign explanations an investigator will be tempted by. There
is no kill chain and no attack flow, because nothing in this evidence establishes an attack. A later
version with host telemetry is intended to add both.

## Known limitations

No endpoint telemetry, so whether the installer executed and what it did are outside this dataset,
and the inconclusive disposition is the honest one for this evidence. The family README lists the
limitations shared by all five datasets.

## Replay and rebuild

```
echolake echo --dataset local:./datasets/kelsonite/kelsonite-cad-plugin-installer --output ./echoed
```

Replay downloads the commit-pinned Hugging Face payloads and checks their SHA-256 values. To rebuild
the ignored local payloads, run `cd datasets/kelsonite && python3 generator/generate.py --dataset kelsonite-cad-plugin-installer`.

CC0 1.0 Universal. Everything here is fictional; see the family README.
