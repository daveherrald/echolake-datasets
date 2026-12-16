# Raw message samples

Four messages from the week, saved as they would come out of a mailbox's "view source" with the
headers Exchange Online stamps on inbound mail. They are not replay inputs. Each one has a matching
row in `../../data/o365_message_trace.csv.gz`, so the trace gives prevalence and the headers give the
routing and authentication story for one copy. File names are the date and the sending domain as it
appears in the From header.

Signatures in the DKIM-Signature headers are placeholders and will not verify; the
Authentication-Results header records the verdicts the receiving tenant produced. DNS and WHOIS facts
for the invented domains and addresses are in `../../osint/lookups.json`.

| File | Trace row | What to read |
|---|---|---|
| `msg-20261020-harwickalloys.eml` | `news@harwickalloys.com`, Tue 2026-10-20 11:30:44Z, six recipients | A supplier newsletter sent through an email service provider. From is the supplier, the first hop and the Return-Path are the provider, DKIM is signed by the provider's domain, SPF passes, DMARC is "none" because the supplier publishes no policy, and the receiver still flagged it as spam. The ordinary shape of legitimate delegation. |
| `msg-20261021-forgeline-erp.eml` | `noreply@forgeline-erp.com`, Wed 2026-10-21 13:15:06Z, one recipient | The ERP system's own purchase-order notification. Auto-Submitted, a product X-Mailer, a no-reply Return-Path, and a negative spam confidence level. The ordinary shape of a system notification. |
| `msg-20261022-kelsonite-com.eml` | `f.delacroix@kelsonite.com` (spoofed), Thu 2026-10-22 16:40:27Z, one recipient | A spoof of the COO asking the controller for an urgent payment. SPF passes for the attacker's envelope domain, DKIM is absent, DMARC fails against kelsonite.com's reject policy, and the tenant quarantined it. The trace row carries Status Quarantined. The shape of a spoof the controls caught. |
| `msg-20261023-kelsonite-benefits-portal.eml` | `hr-enrollment@kelsonite-benefits-portal.com`, Fri 2026-10-23 12:15:33Z, six recipients | Wave two of the enrollment phish. SPF, DKIM, and DMARC all pass because the operator owns the look-alike domain. Reply-To is a free webmail address, the first hop is a VPS, X-Mailer names a bulk-mail library, and the HTML attachment decodes and opens the harvesting URL. The Message-ID is the one wave one used on Thursday. |

Reading order that works: Received headers bottom-up, then From against Return-Path and Reply-To,
then Authentication-Results, then the MIME parts.
