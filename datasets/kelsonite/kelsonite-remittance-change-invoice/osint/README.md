# Canned open-source lookups

The invented hosts in this dataset do not exist, so `dig`, `whois`, passive DNS, and reputation
services cannot answer for them. `lookups.json` records what those lookups would have returned during
the week, keyed by domain and by address. The file holds only what a lookup would have returned, so a
tool that serves it to an investigation agent gives nothing away; the tables below, which say what each
entry is for, are the answer key and stay out of the file.
Timestamps on reputation entries matter: where an entry has a `reputation_timeline`, a lookup made
at alert time and a lookup made later disagree, and both are correct for their moment.

| Domain | Why it is here |
|---|---|
| `kelsonite.com` | The organization's own domain, with its mail and DMARC records, for comparison with anything that resembles it. |
| `harwickalloys.com` | A supplier whose newsletter arrives through an email service provider, showing why the From domain and the first hop differ legitimately. |
| `brightpost-delivery.net` | The email service provider that sends the supplier newsletter. |
| `pellstromtooling.com` | The supplier whose invoice thread the remittance-change message continues; its SPF record names only its own server. |
| `ledgerline-services.com` | The receivables firm the supplier engaged, which explains the relay path and the soft fail and is also what a payment-diversion actor would want you to believe. |
| `docshare-secure.top` | The throwaway domain behind the quarantined spoof of the COO. |
| `forgeline-erp.com` | The ERP vendor whose notifications arrive all week and whose portal and API the ERP server reaches every fifteen minutes. |

| Address | Why it is here |
|---|---|
| `203.0.113.39` | The email service provider's sending address, the first hop on the supplier newsletter. |
| `203.0.113.48` | The receivables firm's relay, the first hop on the remittance-change message. |
| `203.0.113.12` | The supplier's own outbound server, the first hop on Monday's legitimate invoice. |
| `203.0.113.47` | The address behind the quarantined spoof of the COO. |

Addresses are RFC 5737 documentation space and autonomous system numbers are from the private-use
range, so nothing here points at a real network. A tool that serves investigation agents can load
this file as a lookup backend.
