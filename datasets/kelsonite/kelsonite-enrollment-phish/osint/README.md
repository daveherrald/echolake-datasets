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
| `kelsonite-benefits-portal.com` | The harvesting domain: registration four days before the campaign, name servers at a VPS provider, a certificate issued the same day, passive DNS for the apex, the mail host, and the second-stage host, and a reputation timeline. |
| `kc-enrollment-support.com` | The earlier look-alike used for the reconnaissance message, on the same address as the harvesting domain. |
| `benevera-hr.com` | The company's real benefits vendor. Its tenant host name contains the brand and is the sanctioned exception in the look-alike rule. |
| `harwickalloys.com` | A supplier whose newsletter arrives through an email service provider, showing why the From domain and the first hop differ legitimately. |
| `brightpost-delivery.net` | The email service provider that sends the supplier newsletter. |
| `docshare-secure.top` | The throwaway domain behind the quarantined spoof of the COO. |
| `forgeline-erp.com` | The ERP vendor whose notifications arrive all week and whose portal and API the ERP server reaches every fifteen minutes. |

| Address | Why it is here |
|---|---|
| `203.0.113.77` | The VPS behind both attacker domains. Passive DNS ties the reconnaissance domain, the phishing domain, its mail host, and its second-stage host to one address. |
| `203.0.113.39` | The email service provider's sending address, the first hop on the supplier newsletter. |
| `203.0.113.47` | The address behind the quarantined spoof of the COO. |

Addresses are RFC 5737 documentation space and autonomous system numbers are from the private-use
range, so nothing here points at a real network. A tool that serves investigation agents can load
this file as a lookup backend.
