# kelsonite-workbook-to-webmail

One working week of web proxy and mail transaction telemetry from Kelsonite Components, a fictional
180-person precision-components manufacturer, with one case inside ordinary traffic: the
quarter-close margin workbook forwarded to a personal webmail address.

This is one of five Kelsonite datasets that share the same background week; the family README at
[`../README.md`](../README.md) describes the organization, the two sources and their line shapes, the
background, the shared message samples, the generator, replay, and the limitations common to all
five. This page covers the case.

## What it is

- 48,807 events: 46,722 Squid access-log lines and 2,085 message trace rows, Monday 2026-10-19 00:06 UTC to Friday 2026-10-23 23:51 UTC.
- One case, `workbook-to-webmail`, expected disposition inconclusive. The evidence shows what moved, where, and when, and nothing about why; the case is left open on purpose.
- One entry-point Sigma rule on the message trace, `kelsonite_mail_outbound_large_message_to_webmail.yml`, which fires once on Thursday.
- The three message samples shared with every Kelsonite dataset, a staff roster and host inventory, and canned lookups for the personal storage site and the shared background infrastructure.

## Scenario

Thursday 2026-10-22 is the busiest day of quarter close. At 14:58 UTC the controller sends "Q3 margin
bridge v7 (final)", 312 KB, to a financial analyst and the senior accountant. Over the next twenty
minutes the finance team exchanges forty-odd close-related messages. At 15:12:40 the analyst forwards
the workbook to `lucasferreira.fin@gmail.com`, an address whose local part is his own name, 318 KB,
delivered. At 15:40 his workstation requests a personal file-storage site three times in half a
minute and is denied each time by the proxy's personal-storage policy.

Taken one way, an analyst took the quarter's numbers home for the weekend by the only route that
worked. Taken the other, an employee moved the company's margin data to an account the company does
not control and then tried a second channel. The trace carries size, recipient, and timing; it does
not carry content, intent, or the analyst's standing with his manager.

## Timeline

Times are UTC.

| Time | Event | Evidence |
|---|---|---|
| Thu 14:58:17 | `p.nakagawa` (Controller) to `l.ferreira` and `d.abernathy`, "Q3 margin bridge v7 (final)", 312,004 bytes, two Delivered rows | trace |
| Thu 15:04 to 15:22 | Forty-six finance threads on close subjects, the burst the outbound row sits inside | trace |
| Thu 15:12:40 | `l.ferreira` to `lucasferreira.fin@gmail.com`, "FW: Q3 margin bridge v7 (final)", 318,470 bytes, Delivered, ToIP 203.0.113.49. The entry rule fires. | trace |
| Thu 15:40:12, 15:40:21, 15:40:43 | FIN-WS02 `CONNECT www.driftbin.io:443`, TCP_DENIED 403, personal-storage category | proxy |

## Detection rule

| Rule | Log | Level | Matches in this dataset |
|---|---|---|---|
| `rules/sigma/kelsonite_mail_outbound_large_message_to_webmail.yml` | message trace | low | 1, the outbound row at 15:12:40 UTC |

The rule matches a delivered outbound message of 200 KB or more from the organization's domain to a
consumer webmail provider. It matches nothing in the background and nothing in the other four
Kelsonite datasets. Conversions and the pipeline are under `rules/sigma/`.

## Investigation notes

- The outbound size exceeds the inbound size by about 6 KB, the forwarding wrapper. The attachment went intact; this was not a reply with the attachment stripped.
- Search the week's outbound rows for the webmail provider. The rule found one; smaller messages to webmail from other staff are ordinary, and the analyst sent nothing else to this address.
- The recipient's local part matches the sender's name. That is consistent with mailing oneself and is not proof of it.
- The three denied storage requests half an hour later are the second half of the pattern. The proxy worked; the question is what the first channel already carried.
- The burst of close threads around the row is why the row is easy to miss in a by-time view and easy to find in a by-recipient-domain view.
- The controller is both the sender of the original and the analyst's manager. One question to her settles most of this, and that question is outside the dataset.
- Resolution also needs data-loss-prevention context, the attachment's classification, or the analyst's employment status, none of which this dataset carries. Record the inconclusive verdict with what would resolve it, not a guess.

## Scenario metadata

`dataset.yaml` declares the entities (the organization, the workstation, the proxy, the analyst's
account, the controller's account), the observables (the internal and outbound messages, the
personal address, the webmail provider's inbound address, the storage site, host addresses, and the
entry-point rule), and the one case with its disposition and the benign explanations an investigator
will be tempted by. There is no kill chain and no attack flow, because nothing in this evidence
establishes an attack.

## Known limitations

The trace carries no body or attachment names, and there is no data-loss-prevention or HR context, so
the inconclusive disposition is the honest one for this evidence. The family README lists the
limitations shared by all five datasets.

## Replay and rebuild

```
echolake echo --dataset local:./datasets/kelsonite/kelsonite-workbook-to-webmail --output ./echoed
```

Replay downloads the commit-pinned Hugging Face payloads and checks their SHA-256 values. To rebuild
the ignored local payloads, run `cd datasets/kelsonite && python3 generator/generate.py --dataset kelsonite-workbook-to-webmail`.

CC0 1.0 Universal. Everything here is fictional; see the family README.
