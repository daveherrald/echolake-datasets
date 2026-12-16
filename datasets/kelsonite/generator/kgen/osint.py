"""Canned open-source lookups for the invented infrastructure.

Live DNS, WHOIS, and reputation queries cannot answer for hosts that exist only in these datasets,
so the answers an analyst would have found that week are recorded here. Dates are what the record
looked like on the lookup date given, not the state of any real service. Each entry carries a
`scope`: "bg" entries ship with every dataset, case-tagged entries only with the dataset that
carries that case. Each entry also carries a `why`, the plain-words reason it is in the sheet. Both
keys are documentation for the osint README and are stripped from the written lookups file, which
holds only what the lookups would have returned, so a tool that serves the file to an investigation
agent gives nothing away.
"""

from __future__ import annotations

from . import org

REGISTRAR_LEGIT = "Nameharbor Registrar LLC"
REGISTRAR_CHEAP = "Quickreg Domains Ltd"
CLEAN = {"as_of": "2026-10-22", "vendors_flagging": 0, "of": 92}


def _entries():
    ph_ip = org.PHISH_IP
    look_ip = org.LOOKALIKE_IP
    share_ip = org.FILESHARE_IP
    esp_ip = org.sender_ip(org.ESP_DOMAIN)
    ll_ip = org.sender_ip("ledgerline-services.com")
    pt_ip = org.sender_ip("pellstromtooling.com")
    ds_ip = org.sender_ip("docshare-secure.top")
    fl_ip = org.sender_ip("forgeline-erp.com")
    bm_ip = org.dest_ip("www.burrmillcad.com", "business")
    hw_ip = org.dest_ip("www.harwickalloys.com", "business")
    tw_ip = org.sender_ip("tidewater-propulsion.com")
    db_ip = org.dest_ip("www.driftbin.io", "personal-storage")

    domains = {
        org.MAIL_DOMAIN: {
            "scope": "bg",
            "why": "The organization's own domain, with its mail and DMARC records, for comparison with anything that resembles it.",
            "registered": "2011-03-14", "registrar": REGISTRAR_LEGIT, "registrant": "Kelsonite Components LLC (privacy service)",
            "ns": ["ns1.nameharbor-dns.com", "ns2.nameharbor-dns.com"],
            "mx": ["kelsonite-com.mail.protection.outlook.com"],
            "txt": ["v=spf1 include:spf.protection.outlook.com -all"],
            "dmarc": "v=DMARC1; p=reject; rua=mailto:dmarc@kelsonite.com; adkim=s; aspf=s",
            "reputation": CLEAN,
        },
        org.PHISH_DOMAIN: {
            "scope": "c1",
            "why": "The harvesting domain: registration four days before the campaign, name servers at a VPS provider, a certificate issued the same day, passive DNS for the apex, the mail host, and the second-stage host, and a reputation timeline.",
            "registered": "2026-10-18T03:12:44Z", "registrar": REGISTRAR_CHEAP, "registrant": "REDACTED FOR PRIVACY",
            "ns": [f"ns1.{org.VPS_PROVIDER}", f"ns2.{org.VPS_PROVIDER}"],
            "a": [ph_ip], "mx": [f"mail.{org.PHISH_DOMAIN}"],
            "txt": [f"v=spf1 ip4:{ph_ip} -all"],
            "dmarc": "v=DMARC1; p=none",
            "tls": {"issuer": "Let's Encrypt R11", "not_before": "2026-10-18T05:01:09Z", "san": [org.PHISH_DOMAIN, f"www.{org.PHISH_DOMAIN}", org.PHISH_CDN]},
            "passive_dns": [{"name": org.PHISH_DOMAIN, "a": ph_ip, "first_seen": "2026-10-19T02:40Z", "last_seen": "2026-10-23"},
                            {"name": org.PHISH_CDN, "a": ph_ip, "first_seen": "2026-10-21T22:15Z", "last_seen": "2026-10-23"},
                            {"name": f"mail.{org.PHISH_DOMAIN}", "a": ph_ip, "first_seen": "2026-10-21T22:15Z", "last_seen": "2026-10-23"}],
            "reputation_timeline": [{"as_of": "2026-10-22T13:00Z", "vendors_flagging": 0, "of": 92, "categories": []},
                                    {"as_of": "2026-10-22T19:40Z", "vendors_flagging": 4, "of": 92, "categories": ["phishing"]},
                                    {"as_of": "2026-10-23T18:00Z", "vendors_flagging": 11, "of": 92, "categories": ["phishing"]}],
            "web_category": {"2026-10-22T13:50Z": "uncategorized (newly seen)", "2026-10-22T14:05Z": "phishing (feed update 2026.10.22.3)"},
        },
        org.RECON_DOMAIN: {
            "scope": "c1",
            "why": "The earlier look-alike used for the reconnaissance message, on the same address as the harvesting domain.",
            "registered": "2026-10-12T19:30:02Z", "registrar": REGISTRAR_CHEAP, "registrant": "REDACTED FOR PRIVACY",
            "ns": [f"ns1.{org.VPS_PROVIDER}", f"ns2.{org.VPS_PROVIDER}"], "a": [ph_ip], "mx": [f"mail.{org.RECON_DOMAIN}"],
            "txt": [f"v=spf1 ip4:{ph_ip} -all"], "dmarc": None,
            "passive_dns": [{"name": org.RECON_DOMAIN, "a": ph_ip, "first_seen": "2026-10-13T08:02Z", "last_seen": "2026-10-23"}],
            "reputation": CLEAN,
        },
        "benevera-hr.com": {
            "scope": "c1",
            "why": "The company's real benefits vendor. Its tenant host name contains the brand and is the sanctioned exception in the look-alike rule.",
            "registered": "2013-04-09", "registrar": REGISTRAR_LEGIT, "registrant": "Benevera Inc.",
            "ns": ["ns-1.pelorus-cloud.net", "ns-2.pelorus-cloud.net"],
            "mx": ["benevera-hr-com.mail.protection.outlook.com"], "txt": ["v=spf1 include:spf.protection.outlook.com -all"],
            "dmarc": "v=DMARC1; p=reject; rua=mailto:dmarc@benevera-hr.com",
            "passive_dns": [{"name": "kelsonite.benevera-hr.com", "cname": "tenants.benevera-hr.com", "first_seen": "2024-01-11", "last_seen": "2026-10-23"}],
            "reputation": CLEAN,
            "notes": "Customer tenants are served as <customer>.benevera-hr.com. Enrollment mail comes from noreply@benevera-hr.com.",
        },
        "burrmillcad.com": {
            "scope": "c2",
            "why": "The real CAD vendor, for comparison with the look-alike that served the installer.",
            "registered": "2008-06-02", "registrar": REGISTRAR_LEGIT, "registrant": "Burrmill Software Inc.",
            "ns": ["ns1.nameharbor-dns.com", "ns2.nameharbor-dns.com"], "a": [bm_ip],
            "mx": ["burrmillcad-com.mail.protection.outlook.com"], "txt": ["v=spf1 include:spf.protection.outlook.com -all"],
            "dmarc": "v=DMARC1; p=quarantine; rua=mailto:dmarc@burrmillcad.com",
            "reputation": CLEAN,
            "notes": "Vendor of the Burrmill CAD suite. Official plug-in downloads are served from downloads.burrmillcad.com over HTTPS.",
        },
        org.LOOKALIKE_DOMAIN: {
            "scope": "c2",
            "why": "The look-alike that served the installer: a different registrar and hosting provider from the vendor, registered three weeks before the download, flagged two days after it.",
            "registered": "2026-09-30T11:48:19Z", "registrar": REGISTRAR_CHEAP, "registrant": "REDACTED FOR PRIVACY",
            "ns": ["ns-1.pelorus-cloud.net", "ns-2.pelorus-cloud.net"], "a": [look_ip], "mx": [], "txt": [], "dmarc": None,
            "tls": None,
            "passive_dns": [{"name": org.LOOKALIKE_DOMAIN, "a": look_ip, "first_seen": "2026-10-02T14:11Z", "last_seen": "2026-10-23"}],
            "reputation_timeline": [{"as_of": "2026-10-21", "vendors_flagging": 0, "of": 92, "categories": []},
                                    {"as_of": "2026-10-24", "vendors_flagging": 2, "of": 92, "categories": ["malware"]}],
            "web_category": {"2026-10-21": "uncategorized"},
            "notes": "Serves plain HTTP only. The /plugins/ index page lists one installer.",
        },
        org.FILESHARE_DOMAIN: {
            "scope": "c3",
            "why": "A legitimate file-transfer service with a bad reputation inherited from other tenants on its shared edge.",
            "registered": "2017-02-20", "registrar": REGISTRAR_LEGIT, "registrant": "Nordfiles ApS",
            "ns": ["ns-1.pelorus-cloud.net", "ns-2.pelorus-cloud.net"], "a": [share_ip],
            "mx": ["mx1.nordfiles.net"], "txt": ["v=spf1 include:_spf.nordfiles.net -all"], "dmarc": "v=DMARC1; p=quarantine",
            "reputation": {"as_of": "2026-10-22", "vendors_flagging": 3, "of": 92, "categories": ["malicious", "malware"]},
            "notes": "Shared file-transfer service. All customer shares resolve to the same edge address. Direct-download links are served over HTTP for legacy download managers.",
        },
        "tidewater-propulsion.com": {
            "scope": "c3",
            "why": "The customer that sent the share link. Its records show a long-standing domain and a tenant name at the file-transfer service.",
            "registered": "2006-08-15", "registrar": REGISTRAR_LEGIT, "registrant": "Tidewater Propulsion Inc.",
            "a": [tw_ip], "mx": ["tidewater-propulsion-com.mail.protection.outlook.com"],
            "txt": ["v=spf1 include:spf.protection.outlook.com -all"], "dmarc": "v=DMARC1; p=quarantine",
            "passive_dns": [{"name": "tidewater.nordfiles.net", "a": share_ip, "first_seen": "2024-06-03", "last_seen": "2026-10-23"}],
            "reputation": CLEAN,
            "notes": "Marine propulsion manufacturer with a public supplier portal. Mail is hosted on Microsoft 365.",
        },
        "driftbin.io": {
            "scope": "c4",
            "why": "The personal storage service the analyst tried after the webmail send. Policy denies its category.",
            "registered": "2016-05-23", "registrar": REGISTRAR_LEGIT, "registrant": "Driftbin Ltd.",
            "a": [db_ip], "mx": ["mx.driftbin.io"], "txt": ["v=spf1 include:_spf.driftbin.io -all"], "dmarc": "v=DMARC1; p=quarantine",
            "reputation": CLEAN,
            "web_category": {"2026-10-22": "personal-storage"},
            "notes": "Consumer file-storage service with free accounts and shareable links.",
        },
        "harwickalloys.com": {
            "scope": "bg",
            "why": "A supplier whose newsletter arrives through an email service provider, showing why the From domain and the first hop differ legitimately.",
            "registered": "1999-11-08", "registrar": REGISTRAR_LEGIT, "registrant": "Harwick Alloys Inc.",
            "a": [hw_ip], "mx": ["mail.harwickalloys.com"],
            "txt": ["v=spf1 mx include:spf.brightpost-delivery.net -all"], "dmarc": None,
            "reputation": CLEAN,
        },
        org.ESP_DOMAIN: {
            "scope": "bg",
            "why": "The email service provider that sends the supplier newsletter.",
            "registered": "2015-08-30", "registrar": REGISTRAR_LEGIT, "registrant": "Brightpost Inc.",
            "a": [esp_ip], "mx": ["mx.brightpost-delivery.net"], "txt": [f"v=spf1 ip4:{esp_ip} -all"],
            "dmarc": "v=DMARC1; p=reject",
            "reputation": CLEAN,
            "notes": "Bulk email service provider. Customer mail is signed with the provider's DKIM domain unless the customer delegates a selector.",
        },
        "pellstromtooling.com": {
            "scope": "c5",
            "why": "The supplier whose invoice thread the remittance-change message continues; its SPF record names only its own server.",
            "registered": "2004-05-17", "registrar": REGISTRAR_LEGIT, "registrant": "Pellstrom Tooling Co.",
            "a": [org.dest_ip("www.pellstromtooling.com", "business")], "mx": ["outbound.pellstromtooling.com"],
            "txt": [f"v=spf1 ip4:{pt_ip} -all"], "dmarc": "v=DMARC1; p=none",
            "reputation": CLEAN,
        },
        "ledgerline-services.com": {
            "scope": "c5",
            "why": "The receivables firm the supplier engaged, which explains the relay path and the soft fail and is also what a payment-diversion actor would want you to believe.",
            "registered": "2019-01-22", "registrar": REGISTRAR_LEGIT, "registrant": "Ledgerline Services LLC",
            "a": [ll_ip], "mx": ["mail.ledgerline-services.com"], "txt": [f"v=spf1 ip4:{ll_ip} -all"],
            "dmarc": "v=DMARC1; p=none",
            "reputation": CLEAN,
            "notes": "Outsourced accounts-receivable firm. Public site lists Pellstrom Tooling among its clients since September 2026.",
        },
        "docshare-secure.top": {
            "scope": "bg",
            "why": "The throwaway domain behind the quarantined spoof of the COO.",
            "registered": "2026-10-20T06:55:40Z", "registrar": REGISTRAR_CHEAP, "registrant": "REDACTED FOR PRIVACY",
            "a": [ds_ip], "mx": ["mail.docshare-secure.top"], "txt": [f"v=spf1 ip4:{ds_ip} -all"], "dmarc": None,
            "reputation": {"as_of": "2026-10-23", "vendors_flagging": 14, "of": 92, "categories": ["spam", "phishing"]},
        },
        "forgeline-erp.com": {
            "scope": "bg",
            "why": "The ERP vendor whose notifications arrive all week and whose portal and API the ERP server reaches every fifteen minutes.",
            "registered": "2012-09-03", "registrar": REGISTRAR_LEGIT, "registrant": "Forgeline Software Inc.",
            "a": [org.dest_ip("portal.forgeline-erp.com", "business")], "mx": ["forgeline-erp-com.mail.protection.outlook.com"],
            "txt": [f"v=spf1 ip4:{fl_ip} include:spf.protection.outlook.com -all"], "dmarc": "v=DMARC1; p=reject",
            "reputation": CLEAN,
        },
    }

    ips = {
        ph_ip: {"scope": "c1",
                "why": "The VPS behind both attacker domains. Passive DNS ties the reconnaissance domain, the phishing domain, its mail host, and its second-stage host to one address.",
                "asn": "AS64501", "as_name": f"VANTREL-HOSTING, {org.VPS_PROVIDER}", "netblock": "203.0.113.64/26",
                "ptr": f"vps-2217.{org.VPS_PROVIDER}", "country": "US", "abuse_contact": f"abuse@{org.VPS_PROVIDER}",
                "passive_dns": [org.RECON_DOMAIN, org.PHISH_DOMAIN, f"mail.{org.PHISH_DOMAIN}", org.PHISH_CDN],
                "reputation_timeline": [{"as_of": "2026-10-21", "vendors_flagging": 1, "of": 92, "categories": ["suspicious"]},
                                        {"as_of": "2026-10-23", "vendors_flagging": 6, "of": 92, "categories": ["phishing"]}]},
        look_ip: {"scope": "c2",
                  "why": "The installer look-alike's host, at a different provider from the vendor.",
                  "asn": "AS64502", "as_name": "PELORUS-CLOUD, pelorus-cloud.net", "netblock": "198.51.100.192/26",
                  "ptr": None, "country": "US", "abuse_contact": "abuse@pelorus-cloud.net",
                  "passive_dns": [org.LOOKALIKE_DOMAIN],
                  "reputation": CLEAN},
        share_ip: {"scope": "c3",
                   "why": "The file-transfer service's shared edge, which every tenant's share resolves to.",
                   "asn": "AS64502", "as_name": "PELORUS-CLOUD, pelorus-cloud.net", "netblock": "198.51.100.128/26",
                   "ptr": "edge-1.nordfiles.net", "country": "DK", "abuse_contact": "abuse@nordfiles.net",
                   "passive_dns": [org.FILESHARE_DOMAIN, "share.nordfiles.net", "dl.nordfiles.net", "tidewater.nordfiles.net", "aldridge.nordfiles.net"],
                   "reputation": {"as_of": "2026-10-22", "vendors_flagging": 3, "of": 92, "categories": ["malicious"]},
                   "notes": "Shared edge for every Nordfiles tenant."},
        esp_ip: {"scope": "bg",
                 "why": "The email service provider's sending address, the first hop on the supplier newsletter.",
                 "asn": "AS64503", "as_name": "BRIGHTPOST, brightpost-delivery.net", "netblock": "203.0.113.128/27",
                 "ptr": "o3.ptr9124.brightpost-delivery.net", "country": "US", "reputation": CLEAN},
        ll_ip: {"scope": "c5",
                "why": "The receivables firm's relay, the first hop on the remittance-change message.",
                "asn": "AS64504", "as_name": "LEDGERLINE-SVC", "netblock": "203.0.113.56/29", "ptr": "mail.ledgerline-services.com",
                "country": "US", "reputation": CLEAN},
        pt_ip: {"scope": "c5",
                "why": "The supplier's own outbound server, the first hop on Monday's legitimate invoice.",
                "asn": "AS64505", "as_name": "PELLSTROM-TOOLING", "netblock": "203.0.113.40/29", "ptr": "outbound.pellstromtooling.com",
                "country": "US", "reputation": CLEAN},
        ds_ip: {"scope": "bg",
                "why": "The address behind the quarantined spoof of the COO.",
                "asn": "AS64506", "as_name": "CHEAPVPS-RESELL", "netblock": "203.0.113.224/27", "ptr": None, "country": "NL",
                "passive_dns": ["docshare-secure.top", "mail.docshare-secure.top", "invoice-center-mail.com"],
                "reputation": {"as_of": "2026-10-23", "vendors_flagging": 14, "of": 92, "categories": ["spam", "phishing"]}},
    }
    return domains, ips


DOC_KEYS = ("scope", "why")


def _scoped(cases):
    """The domain and address entries that ship with a dataset carrying `cases`, documentation keys included."""
    domains, ips = _entries()

    def keep(table):
        return {key: entry for key, entry in table.items() if entry["scope"] == "bg" or entry["scope"] in cases}

    return keep(domains), keep(ips)


def build(cases):
    """Lookup sheet for a dataset carrying `cases` (a set of case ids such as {"c1"}).

    Only what the lookups would have returned goes into the file. The `scope` and `why` keys stay in
    the generator and the README."""
    domains, ips = _scoped(cases)

    def strip(table):
        return {key: {k: v for k, v in entry.items() if k not in DOC_KEYS} for key, entry in table.items()}

    return {"generated_for": org.ORG,
            "note": "Synthetic lookup results for hosts that exist only in this dataset. Addresses are RFC 5737 documentation space and autonomous system numbers are private-use.",
            "domains": strip(domains), "ips": strip(ips)}


README_HEAD = """# Canned open-source lookups

The invented hosts in this dataset do not exist, so `dig`, `whois`, passive DNS, and reputation
services cannot answer for them. `lookups.json` records what those lookups would have returned during
the week, keyed by domain and by address. The file holds only what a lookup would have returned, so a
tool that serves it to an investigation agent gives nothing away; the tables below, which say what each
entry is for, are the answer key and stay out of the file.
Timestamps on reputation entries matter: where an entry has a `reputation_timeline`, a lookup made
at alert time and a lookup made later disagree, and both are correct for their moment.
"""

README_TAIL = """Addresses are RFC 5737 documentation space and autonomous system numbers are from the private-use
range, so nothing here points at a real network. A tool that serves investigation agents can load
this file as a lookup backend.
"""


def readme(cases):
    """The osint/README.md for a dataset carrying `cases`, with a why-table per key type."""
    domains, ips = _scoped(cases)
    out = [README_HEAD]
    for title, table in (("Domain", domains), ("Address", ips)):
        out.append(f"\n| {title} | Why it is here |\n|---|---|\n")
        out.extend(f"| `{key}` | {entry['why']} |\n" for key, entry in table.items())
    out.append("\n" + README_TAIL)
    return "".join(out)
