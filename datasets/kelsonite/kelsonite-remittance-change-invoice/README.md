# kelsonite-remittance-change-invoice

One working week of web proxy and mail transaction telemetry from Kelsonite Components, a fictional
180-person precision-components manufacturer, with one case inside ordinary traffic: a supplier
invoice announcing new remittance details, delivered through a relay the supplier did not use before.

This is one of five Kelsonite datasets that share the same background week; the family README at
[`../README.md`](../README.md) describes the organization, the two sources and their line shapes, the
background, the shared message samples, the generator, replay, and the limitations common to all
five. This page covers the case.

## What it is

- 48,723 events: 46,719 Squid access-log lines and 2,004 message trace rows, Monday 2026-10-19 00:06 UTC to Friday 2026-10-23 23:51 UTC. No case event is in the proxy log; it is the week's background.
- One case, `remittance-change-invoice`, expected disposition inconclusive. Every signal has an innocent reading and together they are what payment-diversion fraud looks like; the case is left open on purpose.
- One entry-point Sigma rule on the message trace, `kelsonite_mail_inbound_remittance_change.yml`, which fires once on Wednesday.
- Four raw message samples with full headers (the three shared with every Kelsonite dataset plus the relayed follow-up), a staff roster and host inventory, and canned lookups for the supplier, the relay, their addresses, and the shared background infrastructure.

## Scenario

On Monday 2026-10-19 at 15:48 UTC, Pellstrom Tooling's accounts-receivable mailbox sends invoice
48811 to the accounts-payable specialist from the supplier's own mail server. On Wednesday at 20:02
UTC a follow-up arrives in the same thread: the invoice is past due, the supplier's receivables have
moved to Ledgerline Services, and the remittance account on the attached copy has changed. The
message comes through Ledgerline's relay, six Received hops deep, with an SPF soft fail because the
supplier's record names only its own server, no DKIM signature, and a Reply-To at the relay's domain.
The tenant delivers it; the supplier publishes no DMARC policy that would say otherwise.

Ledgerline is real, registered in 2019, and lists Pellstrom among its clients since September. The
follow-up's In-Reply-To names Monday's Message-ID. Both facts explain everything, and both are also
exactly what an actor who had read the supplier's mailbox, or the relay's, would be able to produce.
Nothing in this evidence set separates the two.

## Timeline

Times are UTC.

| Time | Event | Evidence |
|---|---|---|
| Mon 15:48:30 | `ar@pellstromtooling.com` to `g.oyelaran`, "Invoice 48811 for PO 2026-7702", 142,880 bytes, FromIP 203.0.113.12 (the supplier's own server), Delivered, Message-ID `<PT-EXCH01-48811-20261019@pellstromtooling.com>` | trace |
| Wed 19:29 | Date header on the follow-up, 33 minutes before delivery: the message spent half an hour between the supplier's Exchange, the relay's Windows host, and the relay's outbound server | `samples/mail/msg-20261021-pellstromtooling.eml` |
| Wed 20:02:51 | `ar@pellstromtooling.com` to `g.oyelaran`, "Invoice 48811 past due, updated remittance details", 96,344 bytes, FromIP 203.0.113.48 (the relay), Delivered, Message-ID `<CAK3xP9=7d1q@mail.ledgerline-services.com>`. The entry rule fires. | trace, sample |

## Detection rule

| Rule | Log | Level | Matches in this dataset |
|---|---|---|---|
| `rules/sigma/kelsonite_mail_inbound_remittance_change.yml` | message trace | low | 1, the follow-up at 20:02:51 UTC on Wednesday |

The rule matches a delivered inbound message whose subject pairs an invoice with new remittance or
banking details. It matches nothing in the background and nothing in the other four Kelsonite
datasets. Conversions and the pipeline are under `rules/sigma/`.

## Investigation notes

- Read the sample's Received headers bottom-up: the supplier's internal Exchange, the supplier's outbound server, the relay's inbound, a Windows host inside the relay, the relay's outbound server, then Exchange Online. The first two hops are the same path Monday's message took; the next three are new.
- `Received-SPF: Softfail` is correct behavior, not a bug: the supplier's record is `v=spf1 ip4:203.0.113.12 -all` and the connecting address was 203.0.113.48. Relayed mail from a sender that did not add the relay to its record always looks like this. So does mail from someone who is not the sender.
- DKIM is `none`, not `fail`. The supplier does not sign, so there was no signature to break, and the relay could not have broken one.
- Reply-To is at the relay's domain and From is the supplier's. Replies go to a mailbox the supplier does not control. Whether that is a service arrangement or a diversion is the question.
- In-Reply-To matches Monday's Message-ID in the trace. Thread continuity is strong evidence that the author saw Monday's message; it is not evidence of who the author is.
- The lookups show the relay as a legitimate firm that publicly lists this supplier as a client. That fact would be true in the benign case and in a case where the relay had been compromised.
- What settles it is outside the dataset: a call to the supplier on a number from the vendor master, not from the message; the attached account against the vendor master; whether other suppliers' invoices moved to the relay in the same weeks. Record the inconclusive verdict with those steps, and do not pay until one of them is done.

## Scenario metadata

`dataset.yaml` declares the entities (the organization, the supplier, the relay firm, the recipient's
account), the observables (the two messages, the sender and reply-to addresses, the two domains and
their addresses, the attachment, and the entry-point rule), and the one case with its disposition and
the benign explanations an investigator will be tempted by. There is no kill chain and no attack flow,
because nothing in this evidence establishes an attack.

## Known limitations

The attached PDF's contents and the supplier's side of the story are outside the dataset, so the
inconclusive disposition is the honest one for this evidence. The family README lists the limitations
shared by all five datasets.

## Replay and rebuild

```
echolake echo --dataset local:./datasets/kelsonite/kelsonite-remittance-change-invoice --output ./echoed
```

Replay downloads the commit-pinned Hugging Face payloads and checks their SHA-256 values. To rebuild
the ignored local payloads, run `cd datasets/kelsonite && python3 generator/generate.py --dataset kelsonite-remittance-change-invoice`.

CC0 1.0 Universal. Everything here is fictional; see the family README.
