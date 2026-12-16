"""Kelsonite Components: the people, hosts, network, and the outside world they talk to.

Everything here is invented. Internal addressing is 10.40.0.0/16. Every invented external host
uses RFC 5737 documentation space. Public DNS resolvers are the only real external addresses.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .util import IpPool

ORG = "Kelsonite Components"
MAIL_DOMAIN = "kelsonite.com"
AD_DOMAIN = "kelsonite.local"
AD_REALM = "KELSONITE.LOCAL"
TENANT = "kelsonite.onmicrosoft.com"
TIMEZONE = "America/Chicago"


@dataclass
class User:
    login: str
    first: str
    last: str
    dept: str
    title: str
    host: str
    admin: bool = False
    manager: str = ""
    hours: str = "07:30-17:00"

    @property
    def email(self):
        return f"{self.login}@{MAIL_DOMAIN}"

    @property
    def display(self):
        return f"{self.first} {self.last}"

    @property
    def proxy_user(self):
        return f"{self.login}@KELSONITE.LOCAL"


@dataclass
class Host:
    name: str
    ip: str
    role: str
    dept: str
    os: str = "Windows 11 Enterprise 23H2"
    owner: str = ""

    @property
    def fqdn(self):
        return f"{self.name.lower()}.{AD_DOMAIN}"


# Department roster. Logins are first initial plus last name.
USERS = [
    User("p.nakagawa", "Priya", "Nakagawa", "FIN", "Controller", "FIN-WS01", manager="f.delacroix"),
    User("l.ferreira", "Lucas", "Ferreira", "FIN", "Financial Analyst", "FIN-WS02", manager="p.nakagawa"),
    User("d.abernathy", "Dana", "Abernathy", "FIN", "Senior Accountant", "FIN-WS03", manager="p.nakagawa"),
    User("g.oyelaran", "Grace", "Oyelaran", "FIN", "Accounts Payable Specialist", "FIN-WS04", manager="p.nakagawa"),
    User("m.sandoval", "Marisol", "Sandoval", "HR", "HR Manager", "HR-WS01", manager="f.delacroix"),
    User("j.whitcombe", "Jordan", "Whitcombe", "HR", "HR Generalist", "HR-WS02", manager="m.sandoval"),
    User("t.brandvold", "Tomas", "Brandvold", "ENG", "Engineering Manager", "ENG-WS01", manager="f.delacroix"),
    User("a.quintero", "Alejandra", "Quintero", "ENG", "Process Engineer", "ENG-WS02", manager="t.brandvold"),
    User("s.mbeki", "Sipho", "Mbeki", "ENG", "Design Engineer", "ENG-WS03", manager="t.brandvold"),
    User("r.halvorsen", "Rune", "Halvorsen", "ENG", "CNC Programmer", "ENG-WS04", manager="t.brandvold", hours="06:00-15:30"),
    User("e.castellanos", "Elena", "Castellanos", "ENG", "Quality Engineer", "ENG-WS05", manager="t.brandvold"),
    User("o.gruenwald", "Otto", "Gruenwald", "OPS", "Plant Manager", "OPS-WS01", manager="f.delacroix", hours="05:30-15:00"),
    User("b.kowalczyk", "Bartosz", "Kowalczyk", "OPS", "Production Supervisor", "OPS-WS02", manager="o.gruenwald", hours="05:30-15:00"),
    User("n.adeyemi", "Ngozi", "Adeyemi", "OPS", "Shift Lead", "OPS-WS03", manager="o.gruenwald", hours="05:30-15:00"),
    User("c.thibodeaux", "Celeste", "Thibodeaux", "OPS", "Materials Planner", "OPS-WS04", manager="o.gruenwald"),
    User("v.ostrowski", "Viktor", "Ostrowski", "SAL", "Account Manager", "SAL-WS01", manager="f.delacroix"),
    User("h.lindgren", "Hanna", "Lindgren", "SAL", "Sales Operations", "SAL-WS02", manager="v.ostrowski"),
    User("k.obuya", "Kwame", "Obuya", "SAL", "Inside Sales", "SAL-WS03", manager="v.ostrowski"),
    User("t.okafor", "Tobi", "Okafor", "IT", "IT Manager", "IT-WS01", admin=True, manager="f.delacroix"),
    User("m.lindqvist", "Maja", "Lindqvist", "IT", "Systems Administrator", "IT-WS02", admin=True, manager="t.okafor"),
    User("r.castellano", "Rafael", "Castellano", "IT", "Help Desk Technician", "IT-WS03", admin=True, manager="t.okafor"),
    User("y.petrosyan", "Yeva", "Petrosyan", "DEV", "Integration Developer", "DEV-WS01", manager="t.okafor"),
    User("f.delacroix", "Fiona", "Delacroix", "EXEC", "Chief Operating Officer", "EXEC-WS01"),
]
USER_BY_LOGIN = {u.login: u for u in USERS}
USER_BY_HOST = {u.host: u for u in USERS}

SERVICE_ACCOUNTS = ["svc-backup", "svc-erp", "svc-scan", "svc-wsus"]

# Workstation VLANs are DHCP; these are the leases held all week. Servers are static.
_WS_IPS = {
    "FIN-WS01": "10.40.20.101", "FIN-WS02": "10.40.20.102", "FIN-WS03": "10.40.20.103", "FIN-WS04": "10.40.20.104",
    "HR-WS01": "10.40.20.111", "HR-WS02": "10.40.20.112", "EXEC-WS01": "10.40.20.120",
    "ENG-WS01": "10.40.30.101", "ENG-WS02": "10.40.30.102", "ENG-WS03": "10.40.30.103", "ENG-WS04": "10.40.30.104",
    "ENG-WS05": "10.40.30.105", "DEV-WS01": "10.40.30.120",
    "OPS-WS01": "10.40.40.101", "OPS-WS02": "10.40.40.102", "OPS-WS03": "10.40.40.103", "OPS-WS04": "10.40.40.104",
    "SAL-WS01": "10.40.40.111", "SAL-WS02": "10.40.40.112", "SAL-WS03": "10.40.40.113",
    "IT-WS01": "10.40.50.101", "IT-WS02": "10.40.50.102", "IT-WS03": "10.40.50.103",
}

HOSTS = [Host(u.host, _WS_IPS[u.host], "workstation", u.dept, owner=u.login) for u in USERS]
HOSTS += [
    Host("KC-DC01", "10.40.10.10", "domain-controller", "IT", os="Windows Server 2022"),
    Host("KC-FS01", "10.40.10.20", "file-server", "IT", os="Windows Server 2022"),
    Host("KC-ERP01", "10.40.10.30", "erp-application", "IT", os="Windows Server 2022"),
    Host("KC-WEB01", "10.40.10.40", "intranet-web", "IT", os="Ubuntu 24.04"),
    Host("KC-WSUS01", "10.40.10.50", "update-server", "IT", os="Windows Server 2022"),
    Host("KC-PRX01", "10.40.10.8", "web-proxy", "IT", os="Ubuntu 24.04"),
    Host("KC-SNS01", "10.40.10.250", "network-sensor", "IT", os="Ubuntu 24.04"),
]
HOST_BY_NAME = {h.name: h for h in HOSTS}

PROXY_HOST = "KC-PRX01"
PROXY_PORT = 3128
INTERNAL_CIDRS = ["10.40.0.0/16"]

IPS = IpPool()

# ---------------------------------------------------------------------------
# The outside world. Categories drive proxy policy and browsing mixes.
# Policy: streaming, webmail, social, personal-storage, and newly-seen are denied.
# ---------------------------------------------------------------------------

DENIED_CATEGORIES = {"streaming", "webmail", "social", "personal-storage", "newly-seen", "phishing", "adware"}

# (host, category, scheme, weight). https hosts appear as CONNECT host:443.
DESTINATIONS = [
    # Microsoft 365 and Windows plumbing: the bulk of every workstation's day.
    ("outlook.office365.com", "m365", "https", 90),
    ("login.microsoftonline.com", "m365", "https", 70),
    ("teams.microsoft.com", "m365", "https", 60),
    ("graph.microsoft.com", "m365", "https", 50),
    ("kelsonite.sharepoint.com", "m365", "https", 45),
    ("kelsonite-my.sharepoint.com", "m365", "https", 30),
    ("substrate.office.com", "m365", "https", 25),
    ("officeclient.microsoft.com", "m365", "https", 15),
    ("config.office.com", "m365", "https", 12),
    ("presence.teams.microsoft.com", "m365", "https", 20),
    ("ctldl.windowsupdate.com", "update", "http", 14),
    ("download.windowsupdate.com", "update", "http", 6),
    ("fe3cr.delivery.mp.microsoft.com", "update", "https", 10),
    ("definitionupdates.microsoft.com", "update", "https", 8),
    ("settings-win.data.microsoft.com", "telemetry", "https", 18),
    ("v10.events.data.microsoft.com", "telemetry", "https", 16),
    ("self.events.data.microsoft.com", "telemetry", "https", 8),
    ("www.msftconnecttest.com", "telemetry", "http", 10),
    ("update.googleapis.com", "update", "https", 12),
    ("safebrowsing.googleapis.com", "telemetry", "https", 9),
    ("clients2.google.com", "telemetry", "https", 7),
    ("edge.microsoft.com", "telemetry", "https", 8),
    ("ocsp.digicert.com", "pki", "http", 14),
    ("crl3.digicert.com", "pki", "http", 5),
    ("ocsp.pki.goog", "pki", "http", 8),
    ("r3.o.lencr.org", "pki", "http", 6),
    ("ocsp.sectigo.com", "pki", "http", 4),
    # Business SaaS and line-of-business vendors.
    ("portal.forgeline-erp.com", "business", "https", 25),
    ("api.forgeline-erp.com", "business", "https", 20),
    ("support.forgeline-erp.com", "business", "https", 4),
    ("www.burrmillcad.com", "business", "https", 10),
    ("licensing.burrmillcad.com", "business", "https", 6),
    ("downloads.burrmillcad.com", "business", "https", 3),
    ("app.benevera-hr.com", "business", "https", 12),
    ("kelsonite.benevera-hr.com", "business", "https", 10),
    ("www.harwickalloys.com", "business", "https", 4),
    ("www.tidewater-propulsion.com", "business", "https", 3),
    ("nordfiles.net", "file-transfer", "https", 3),
    ("www.ups.com", "business", "https", 6),
    ("www.fedex.com", "business", "https", 5),
    ("www.mcmaster.com", "business", "https", 6),
    ("www.grainger.com", "business", "https", 4),
    ("www.zoom.us", "business", "https", 8),
    ("zoom.us", "business", "https", 6),
    ("www.docusign.net", "business", "https", 3),
    ("app.smartsheet.com", "business", "https", 5),
    ("www.adp.com", "business", "https", 5),
    ("workforcenow.adp.com", "business", "https", 6),
    ("www.wellsfargo.com", "business", "https", 3),
    ("www.linkedin.com", "business", "https", 7),
    # Search, reference, news, weather.
    ("www.google.com", "search", "https", 40),
    ("www.bing.com", "search", "https", 18),
    ("duckduckgo.com", "search", "https", 4),
    ("en.wikipedia.org", "reference", "https", 10),
    ("www.reuters.com", "news", "https", 6),
    ("apnews.com", "news", "https", 5),
    ("www.bbc.com", "news", "https", 5),
    ("www.npr.org", "news", "https", 4),
    ("weather.com", "news", "https", 6),
    ("www.accuweather.com", "news", "https", 3),
    ("www.espn.com", "news", "https", 4),
    # Developer and engineering reference.
    ("github.com", "developer", "https", 10),
    ("api.github.com", "developer", "https", 6),
    ("pypi.org", "developer", "https", 5),
    ("files.pythonhosted.org", "developer", "https", 4),
    ("stackoverflow.com", "developer", "https", 8),
    ("learn.microsoft.com", "developer", "https", 9),
    ("docs.python.org", "developer", "https", 3),
    ("registry.npmjs.org", "developer", "https", 4),
    ("www.cadtalk-forum.net", "reference", "https", 3),
    ("www.engineeringtoolbox.com", "reference", "https", 3),
    ("www.practicalmachinist.com", "reference", "https", 3),
    # Denied by policy.
    ("www.youtube.com", "streaming", "https", 9),
    ("www.netflix.com", "streaming", "https", 3),
    ("open.spotify.com", "streaming", "https", 6),
    ("www.twitch.tv", "streaming", "https", 2),
    ("mail.google.com", "webmail", "https", 7),
    ("outlook.live.com", "webmail", "https", 4),
    ("mail.yahoo.com", "webmail", "https", 3),
    ("www.facebook.com", "social", "https", 6),
    ("www.instagram.com", "social", "https", 4),
    ("www.tiktok.com", "social", "https", 3),
    ("www.reddit.com", "social", "https", 5),
    ("www.dropbox.com", "personal-storage", "https", 3),
    ("www.wetransfer.com", "personal-storage", "https", 2),
    ("www.driftbin.io", "personal-storage", "https", 2),
    # Ads and trackers that ride along with ordinary browsing.
    ("www.googletagmanager.com", "ads", "https", 12),
    ("www.google-analytics.com", "ads", "https", 10),
    ("securepubads.g.doubleclick.net", "ads", "https", 8),
    ("cdn.cookielaw.org", "ads", "https", 6),
    ("static.cloudflareinsights.com", "ads", "https", 5),
]

# Shared infrastructure that serves many of the above through one front door.
CDN_HOSTS = [
    ("cdnjs.cloudflare.com", 12), ("ajax.googleapis.com", 10), ("fonts.googleapis.com", 12),
    ("fonts.gstatic.com", 11), ("static.cloud.coveo.com", 2), ("cdn.jsdelivr.net", 6),
    ("code.jquery.com", 4), ("unpkg.com", 3), ("res.cdn.office.net", 14), ("shell.cdn.office.net", 8),
    ("statics.teams.cdn.office.net", 10), ("aadcdn.msftauth.net", 9), ("js.monitor.azure.com", 5),
    ("az764295.vo.msecnd.net", 3), ("cdn.sstatic.net", 4), ("github.githubassets.com", 5),
    ("avatars.githubusercontent.com", 3), ("i.ytimg.com", 2), ("upload.wikimedia.org", 5),
]

DEPT_MIX = {
    # category weights by department; m365 plus telemetry plus pki are added for everyone
    "FIN": {"business": 30, "search": 14, "news": 6, "reference": 3, "ads": 10, "cdn": 14, "developer": 0},
    "HR": {"business": 34, "search": 12, "news": 8, "reference": 2, "ads": 10, "cdn": 14, "developer": 0},
    "ENG": {"business": 22, "search": 14, "news": 4, "reference": 12, "ads": 8, "cdn": 14, "developer": 8},
    "OPS": {"business": 20, "search": 10, "news": 8, "reference": 6, "ads": 8, "cdn": 12, "developer": 0},
    "SAL": {"business": 28, "search": 14, "news": 8, "reference": 2, "ads": 12, "cdn": 14, "developer": 0},
    "IT": {"business": 14, "search": 16, "news": 4, "reference": 6, "ads": 6, "cdn": 12, "developer": 22},
    "DEV": {"business": 8, "search": 14, "news": 3, "reference": 6, "ads": 6, "cdn": 12, "developer": 34},
    "EXEC": {"business": 26, "search": 12, "news": 14, "reference": 2, "ads": 10, "cdn": 14, "developer": 0},
}

# A few words to assemble a believable long tail of one-off destinations.
TAIL_WORDS = ["harbor", "ledger", "quartz", "meadow", "pivot", "summit", "orchard", "tandem", "vector", "lumen",
              "granite", "willow", "beacon", "cobalt", "ember", "fathom", "juniper", "kestrel", "marlin", "nimbus",
              "osprey", "paragon", "ripple", "saffron", "tundra", "umber", "verdant", "wren", "zenith", "alder",
              "basalt", "cinder", "dune", "fjord", "garnet", "heron", "indigo", "jasper", "kelp", "lagoon"]
TAIL_SUFFIX = ["media", "labs", "press", "works", "hub", "cloud", "group", "supply", "metrics", "tools", "digest",
               "journal", "mart", "studio", "systems"]
TAIL_TLD = ["com", "com", "com", "net", "org", "io", "co"]
TAIL_PREFIX = ["www", "www", "cdn", "static", "api", "assets", "img", "app"]

# External organizations that exchange mail with Kelsonite.
SUPPLIERS = [
    ("Harwick Alloys", "harwickalloys.com", ["quotes", "j.harwick", "orders", "ar"]),
    ("Pellstrom Tooling", "pellstromtooling.com", ["sales", "m.pellstrom", "invoices"]),
    ("Carbide Direct", "carbidedirect-supply.com", ["orders", "support"]),
    ("Midwest Heat Treat", "midwestheattreat.net", ["scheduling", "d.reilly"]),
    ("Forgeline ERP", "forgeline-erp.com", ["noreply", "support", "billing"]),
    ("Burrmill CAD", "burrmillcad.com", ["licensing", "noreply", "support"]),
    ("Benevera HR", "benevera-hr.com", ["noreply", "enrollment"]),
]
CUSTOMERS = [
    ("Tidewater Propulsion", "tidewater-propulsion.com", ["s.nordqvist", "purchasing", "qa"]),
    ("Aldridge Pump Works", "aldridgepumps.com", ["r.aldridge", "buyers"]),
    ("Corrigan Aerospace Components", "corrigan-aero.com", ["supplier.quality", "b.corrigan"]),
    ("Northfield Rail Systems", "northfieldrail.com", ["procurement", "t.moreau"]),
    ("Veritas Fluid Controls", "veritasfluid.com", ["engineering", "l.sato"]),
]
SAAS_SENDERS = [
    ("noreply", "forgeline-erp.com", "Forgeline ERP"),
    ("no-reply", "sharepointonline.com", "SharePoint Online"),
    ("notifications", "github.com", "GitHub"),
    ("noreply", "zoom.us", "Zoom"),
    ("dse_NA4", "docusign.net", "DocuSign"),
    ("noreply", "benevera-hr.com", "Benevera"),
    ("alerts", "adp.com", "ADP"),
]
NEWSLETTERS = [
    ("news", "harwickalloys.com", "Harwick Alloys Monthly", "brightpost-delivery.net"),
    ("insights", "practicalmachinist.com", "Practical Machinist Digest", "brightpost-delivery.net"),
    ("updates", "mcmaster.com", "McMaster-Carr", "brightpost-delivery.net"),
]
SPAM_DOMAINS = ["promo-dealsonline.biz", "winner-notify.info", "best-rates-now.click", "crypto-signals-daily.xyz",
                "invoice-center-mail.com", "docshare-secure.top"]

# Mail infrastructure addresses.
EXO_INBOUND_IPS = ["203.0.113.21", "203.0.113.22"]      # Kelsonite's Exchange Online front doors (ToIP for inbound is blank)
MX_IPS = {}  # destination MX per external domain, filled lazily


def mx_ip(domain):
    return IPS.get(f"mx:{domain}", "203.0.113")


def sender_ip(domain):
    return IPS.get(f"mta:{domain}", "203.0.113")


def dest_ip(host, category):
    if f"web:{host}" in IPS._assigned:
        return IPS._assigned[f"web:{host}"]
    if category == "tail":
        return IPS.tail(f"web:{host}")
    block = "192.0.2" if category in ("m365", "cdn", "telemetry", "update", "ads", "pki", "search") else "198.51.100"
    return IPS.get(f"web:{host}", block)


# The week's hostile and ambiguous infrastructure, pinned so the OSINT sheet and logs agree.
PHISH_DOMAIN = "kelsonite-benefits-portal.com"
PHISH_CDN = "cdn-assets.kelsonite-benefits-portal.com"
PHISH_IP = IPS.get(f"web:{PHISH_DOMAIN}", fixed="203.0.113.77")
IPS.get(f"web:{PHISH_CDN}", fixed="203.0.113.77")
IPS.get(f"mta:{PHISH_DOMAIN}", fixed="203.0.113.77")
RECON_DOMAIN = "kc-enrollment-support.com"
IPS.get(f"mta:{RECON_DOMAIN}", fixed="203.0.113.77")
IPS.get(f"web:{RECON_DOMAIN}", fixed="203.0.113.77")
LOOKALIKE_DOMAIN = "burrmillcad-updates.com"
LOOKALIKE_IP = IPS.get(f"web:{LOOKALIKE_DOMAIN}", fixed="198.51.100.212")
FILESHARE_DOMAIN = "nordfiles.net"
FILESHARE_IP = IPS.get(f"web:{FILESHARE_DOMAIN}", fixed="198.51.100.140")
VPS_PROVIDER = "vantrel-hosting.net"
ESP_DOMAIN = "brightpost-delivery.net"
PERSONAL_WEBMAIL = "gmail.com"
PUP_DOMAIN = "ext-sync.brightsearch-toolbar.net"
IPS.get(f"web:{PUP_DOMAIN}", fixed="198.51.100.77")


# Every address the planted sequences and the lookup sheet refer to is assigned here, in one fixed
# order, so that each dataset built from this organization agrees on them whichever cases it carries.
def _preassign():
    for host, cat, _scheme, _w in DESTINATIONS:
        dest_ip(host, cat)
    for host, _w in CDN_HOSTS:
        dest_ip(host, "cdn")
    for host in ("www.burrmillcad.com", "licensing.burrmillcad.com", "www.pellstromtooling.com"):
        dest_ip(host, "business")
    for _name, domain, _locals in SUPPLIERS + CUSTOMERS:
        sender_ip(domain)
        mx_ip(domain)
    for _local, domain, _label in SAAS_SENDERS:
        sender_ip(domain)
    for _local, domain, _label, esp in NEWSLETTERS:
        sender_ip(domain)
        sender_ip(esp)
    for domain in SPAM_DOMAINS:
        sender_ip(domain)
    for domain in (ESP_DOMAIN, "ledgerline-services.com"):
        sender_ip(domain)
    mx_ip(PERSONAL_WEBMAIL)


_preassign()
