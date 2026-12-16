"""Office 365 message trace for kelsonite.com, plus five raw message samples."""

from __future__ import annotations

import uuid
from collections import Counter
from contextlib import contextmanager
from datetime import timedelta

from . import org
from .util import WORKDAYS, Rng, day_local, iso, rfc2822, utc

TRACE_COLUMNS = ["timestamp", "Received", "SenderAddress", "RecipientAddress", "Subject", "Status",
                 "ToIP", "FromIP", "Size", "MessageId", "MessageTraceId", "Organization", "Index"]

SUBJECTS = {
    "FIN": ["Q3 close checklist", "AP aging review", "Vendor payment run {d}", "Expense report approvals",
            "Updated cost center mapping", "Month-end accruals", "Budget variance notes", "Audit PBC list items",
            "Wire approval needed", "Credit memo for invoice {n}"],
    "HR": ["Open enrollment timeline", "New hire paperwork", "PTO policy clarification", "Interview panel for {d}",
           "Benefits vendor call notes", "Updated org chart", "Training compliance report", "Safety committee minutes"],
    "ENG": ["Drawing rev {n} release", "Tolerance stack-up on housing {n}", "ECO-{n} review", "Fixture design for cell 3",
            "CMM report, lot {n}", "Material cert for heat {n}", "Tooling list for job {n}", "CAD license renewal",
            "Post-processor change for the Mazak", "First article inspection {n}"],
    "OPS": ["Shift schedule week {d}", "Downtime report, cell 2", "Scrap summary {d}", "Preventive maintenance Friday",
            "Material shortage on {n}", "Shipping cutoff reminder", "Cycle time study", "Safety walk findings"],
    "SAL": ["Quote {n} follow-up", "RFQ from {c}", "PO {n} acknowledgment", "Lead time question", "Pricing update for {c}",
            "Customer visit next week", "Blanket order renewal", "Forecast review with {c}"],
    "IT": ["Patch window Thursday", "Help desk ticket {n}", "Web filter policy update", "VPN certificate renewal",
           "Backup job status", "Laptop refresh schedule", "MFA enrollment reminder", "ERP integration test"],
    "DEV": ["ERP connector build {n}", "API rate limit change", "Deploy notes {d}", "Unit test failures on main"],
    "EXEC": ["Board deck draft", "Q4 priorities", "Capex request review", "Weekly staff meeting agenda"],
}
PAIRS = {"FIN": ["FIN", "SAL", "EXEC", "OPS"], "HR": ["HR", "FIN", "EXEC", "ENG", "OPS", "SAL", "IT"],
         "ENG": ["ENG", "OPS", "SAL", "IT"], "OPS": ["OPS", "ENG", "FIN", "HR"], "SAL": ["SAL", "FIN", "ENG", "EXEC"],
         "IT": ["IT", "DEV", "FIN", "HR", "ENG"], "DEV": ["DEV", "IT", "ENG"], "EXEC": ["EXEC", "FIN", "HR", "SAL", "OPS", "ENG"]}

ALL_STAFF = f"all-staff@{org.MAIL_DOMAIN}"

# Message ids that the samples, the trace, and the manifests share.
PHISH_MSGID = f"<20261022134701.4F2A9B1C@{org.PHISH_DOMAIN}>"
RECON_MSGID = f"<a7f1e2c9d0b84f6e9a1d@{org.RECON_DOMAIN}>"
NEWSLETTER_MSGID = "<01000199f3b2c7d4-6a1e2b3c-4d5e-4f60-9a7b-8c9d0e1f2a3b-000000@brightpost-delivery.net>"
ERP_MSGID = "<FL-NOTIFY-2026-7741-00412@forgeline-erp.com>"
INVOICE_ORIGINAL_MSGID = "<PT-EXCH01-48811-20261019@pellstromtooling.com>"
INVOICE_MSGID = "<CAK3xP9=7d1q@mail.ledgerline-services.com>"
SPOOF_MSGID = "<9f0c2e7a1b3d4c5e6f708192a3b4c5d6@mail.docshare-secure.top>"

CASES_WITH_MAIL = ("c1", "c3", "c4", "c5")  # c2 leaves no trace in mail

# Raw message samples: (file name, scope, builder). Scope "bg" ships with every dataset.
SAMPLES = [
    ("msg-20261020-harwickalloys.eml", "bg", "_sample_newsletter"),
    ("msg-20261021-forgeline-erp.eml", "bg", "_sample_erp_notice"),
    ("msg-20261021-pellstromtooling.eml", "c5", "_sample_invoice_relay"),
    ("msg-20261022-kelsonite-com.eml", "bg", "_sample_coo_spoof"),
    ("msg-20261023-kelsonite-benefits-portal.eml", "c1", "_sample_phish_wave2"),
]


class MailGen:
    def __init__(self, rng: Rng):
        self.r = rng
        self.rows = []  # dicts
        self.samples = {}  # filename -> bytes
        self._idx = 0
        self._exo_hosts = ["BN8PR12MB2609", "CH2PR12MB4231", "DM6PR12MB3178", "SA1PR12MB7490", "MW4PR12MB5865"]

    # --------------------------------------------------------------- helpers
    def _trace_id(self):
        return str(uuid.UUID(int=self.r.getrandbits(128)))

    def _exo_message_id(self):
        h = self.r.pick(self._exo_hosts)
        return f"<{h}{self.r.randrange(16**16):016X}@{h}.namprd12.prod.outlook.com>"

    def _ext_message_id(self, domain):
        return f"<{self.r.randrange(16**12):012x}.{self.r.randrange(10**9):09d}@{domain}>"

    def _row(self, ts, sender, rcpt, subject, status, size, msgid, *, to_ip="", from_ip="", trace_id=None):
        self._idx += 1
        self.rows.append({
            "timestamp": iso(ts), "Received": iso(ts), "SenderAddress": sender, "RecipientAddress": rcpt,
            "Subject": subject, "Status": status, "ToIP": to_ip, "FromIP": from_ip, "Size": str(size),
            "MessageId": msgid, "MessageTraceId": trace_id or self._trace_id(), "Organization": org.MAIL_DOMAIN,
            "Index": str(self._idx)})

    def _internal(self, ts, sender, rcpts, subject, size=None, msgid=None):
        size = size or self.r.lognormal_int(16_000, 0.7, 2_800, 400_000)
        if self.r.maybe(0.14):
            size = self.r.lognormal_int(190_000, 0.9, 40_000, 9_000_000)
        msgid = msgid or self._exo_message_id()
        tid = self._trace_id()
        for rc in rcpts:
            self._row(ts, sender, rc, subject, "Delivered", size, msgid, trace_id=tid)
        return msgid, size

    def _inbound(self, ts, sender, rcpts, subject, size, status="Delivered", msgid=None, from_ip=None):
        domain = sender.split("@")[1]
        from_ip = from_ip or org.sender_ip(domain)
        msgid = msgid or self._ext_message_id(domain)
        tid = self._trace_id()
        for rc in rcpts:
            st = status if isinstance(status, str) else status.get(rc, "Delivered")
            self._row(ts, sender, rc, subject, st, size, msgid, from_ip=from_ip, trace_id=tid)
        return msgid

    def _outbound(self, ts, sender, rcpt, subject, size, status="Delivered", msgid=None):
        domain = rcpt.split("@")[1]
        msgid = msgid or self._exo_message_id()
        self._row(ts, sender, rcpt, subject, status, size, msgid, to_ip=org.mx_ip(domain))
        return msgid

    def _subject(self, dept, customer=None):
        s = self.r.pick(SUBJECTS[dept])
        return s.format(n=self.r.randint(1040, 9870), d=self.r.pick(["10/19", "10/20", "10/21", "10/22", "10/23", "43"]),
                        c=customer or self.r.pick(org.CUSTOMERS)[0])

    def _work_time(self, day, user=None, lo=7.5, hi=17.0):
        if user:
            a, b = user.hours.split("-")
            lo = int(a[:2]) + int(a[3:]) / 60
            hi = int(b[:2]) + int(b[3:]) / 60
        return day_local(day, 0) + timedelta(hours=self.r.uniform(lo, hi))

    # ------------------------------------------------------------ background
    def internal_day(self, day, n_threads):
        r = self.r
        for _ in range(n_threads):
            sender = r.pick(org.USERS)
            dept = sender.dept
            pool = [u for u in org.USERS if u.dept in PAIRS[dept] and u != sender]
            k = min(len(pool), r.lognormal_int(1, 0.7, 1, 5))
            rcpts = r.sample(pool, k)
            subject = self._subject(dept)
            t = self._work_time(day, sender)
            self._internal(t, sender.email, [u.email for u in rcpts], subject)
            # replies
            for _i in range(r.weighted([0, 1, 2, 3, 4], [35, 30, 20, 10, 5])):
                t = t + timedelta(minutes=r.lognormal_int(25, 1.0, 2, 300))
                if t > day + timedelta(hours=23):
                    break
                replier = r.pick(rcpts)
                prefix = "FW: " if r.maybe(0.12) else "RE: "
                to = [sender.email] + [u.email for u in rcpts if u != replier and r.maybe(0.5)]
                self._internal(t, replier.email, to, prefix + subject.removeprefix("RE: ").removeprefix("FW: "))
                sender, rcpts = replier, [u for u in org.USERS if u.email in to]

    def external_day(self, day):
        r = self.r
        # suppliers and customers writing in
        for _ in range(r.randint(10, 16)):
            name, domain, locals_ = r.pick(org.SUPPLIERS + org.CUSTOMERS)
            sender = f"{r.pick(locals_)}@{domain}"
            dept = "SAL" if (name, domain, locals_) in org.CUSTOMERS else r.pick(["FIN", "ENG", "OPS"])
            rcpts = r.sample([u for u in org.USERS if u.dept == dept], r.randint(1, 2))
            self._inbound(self._work_time(day, lo=6.5, hi=18.5), sender, [u.email for u in rcpts],
                          self._subject(dept, name), r.lognormal_int(24_000, 0.9, 3_000, 6_000_000))
        # SaaS notifications
        for _ in range(r.randint(9, 15)):
            local_, domain, _label = r.pick(org.SAAS_SENDERS)
            u = r.pick(org.USERS)
            subj = r.pick(["Your weekly summary", "Document completed", "Sign-in from a new device", "Meeting recording ready",
                           "Invoice available", "Pull request merged", "Reminder: timesheet due", "Approval requested"])
            self._inbound(self._work_time(day, lo=0.5, hi=18.5), f"{local_}@{domain}", [u.email], subj,
                          r.lognormal_int(11_000, 0.5, 4_000, 60_000))
        # newsletters through the ESP
        if r.maybe(0.7):
            local_, domain, label, esp = r.pick(org.NEWSLETTERS)
            rcpts = r.sample(org.USERS, r.randint(3, 8))
            self._inbound(self._work_time(day, lo=4, hi=9), f"{local_}@{domain}", [u.email for u in rcpts],
                          f"{label}: {r.pick(['October edition', 'new arrivals', 'shop notes', 'price list update'])}",
                          r.lognormal_int(55_000, 0.4, 20_000, 200_000), from_ip=org.sender_ip(esp))
        # spam
        for _ in range(r.randint(4, 9)):
            domain = r.pick(org.SPAM_DOMAINS)
            u = r.pick(org.USERS)
            status = r.weighted(["FilteredAsSpam", "Quarantined", "Delivered"], [7, 2, 1])
            subj = r.pick(["You have (1) pending payment", "Final reminder: your account", "Exclusive rates for your business",
                           "Shared document waiting", "Congratulations, you were selected", "Unpaid invoice attached"])
            self._inbound(self._work_time(day, lo=0.5, hi=18.5), f"{r.pick(['billing', 'notice', 'admin', 'team', 'info'])}@{domain}",
                          [u.email], subj, r.lognormal_int(9_000, 0.6, 2_000, 90_000), status=status)
        # outbound to the outside world
        for _ in range(r.randint(14, 22)):
            u = r.pick([x for x in org.USERS if x.dept in ("SAL", "FIN", "ENG", "OPS", "HR")])
            name, domain, locals_ = r.pick(org.SUPPLIERS + org.CUSTOMERS)
            status = "Delivered"
            if r.maybe(0.03):
                domain = domain.replace(".com", "-corp.com") if ".com" in domain else domain + ".invalid"
                status = "Failed"
            elif r.maybe(0.01):
                status = "Pending"
            self._outbound(self._work_time(day, u), u.email, f"{r.pick(locals_)}@{domain}", self._subject(u.dept, name),
                           r.lognormal_int(22_000, 0.9, 3_000, 8_000_000), status=status)

    def all_staff(self, ts, sender, subject, size):
        msgid = self._exo_message_id()
        tid = self._trace_id()
        self._row(ts, sender, ALL_STAFF, subject, "Expanded", size, msgid, trace_id=tid)
        for u in org.USERS:
            self._row(ts + timedelta(seconds=self.r.randint(1, 9)), sender, u.email, subject, "Delivered", size, msgid, trace_id=tid)

    # --------------------------------------------------------------- planted
    # Each planted block runs under its own generator (see _using), so its rows are identical in
    # every dataset that includes it, whatever else that dataset carries.

    @contextmanager
    def _using(self, rng):
        saved, self.r = self.r, rng
        try:
            yield
        finally:
            self.r = saved

    @staticmethod
    def _E(login):
        return org.USER_BY_LOGIN[login].email

    def planted_background(self):
        """Messages every dataset carries: the three all-staff sends of the week, a supplier newsletter
        through an email service provider, the ERP system's notice, and a spoof of the COO that the
        tenant's DMARC policy quarantines."""
        E = self._E
        self.all_staff(utc(2026, 10, 19, 13, 5, 22), E("m.sandoval"),
                       "Open enrollment opens Monday 10/26: what you need to do", 31_204)
        self._inbound(utc(2026, 10, 20, 11, 30, 44), "news@harwickalloys.com",
                      [E("t.brandvold"), E("s.mbeki"), E("a.quintero"), E("o.gruenwald"), E("c.thibodeaux"), E("r.halvorsen")],
                      "Harwick Alloys Monthly: October edition", 58_912, msgid=NEWSLETTER_MSGID, from_ip=org.sender_ip(org.ESP_DOMAIN))
        self._inbound(utc(2026, 10, 21, 13, 15, 6), "noreply@forgeline-erp.com", [E("g.oyelaran")],
                      "PO 2026-7741 approval required", 9_340, msgid=ERP_MSGID)
        self.all_staff(utc(2026, 10, 21, 14, 2, 10), E("t.okafor"),
                       "Web filter policy update this week (new category feed)", 9_118)
        self.all_staff(utc(2026, 10, 22, 14, 30, 5), E("f.delacroix"), "Q3 results and Q4 priorities", 48_650)
        self._inbound(utc(2026, 10, 22, 16, 40, 27), E("f.delacroix"), [E("p.nakagawa")], "Quick task", 6_212,
                      status="Quarantined", msgid=SPOOF_MSGID, from_ip=org.sender_ip("docshare-secure.top"))

    def case_c1(self):
        """Enrollment phish: Tuesday reconnaissance to the two HR mailboxes from the server that later
        sends the phish, wave one on Thursday at 13:47 UTC to nine recipients, wave two on Friday to
        six more with an attachment and the same message id."""
        E = self._E
        self._inbound(utc(2026, 10, 20, 15, 48, 2), f"support@{org.RECON_DOMAIN}", [E("j.whitcombe"), E("m.sandoval")],
                      "Enrollment platform migration: confirm your HR contact", 12_406, msgid=RECON_MSGID, from_ip=org.PHISH_IP)
        phish_sender = f"hr-enrollment@{org.PHISH_DOMAIN}"
        wave1 = ["d.abernathy", "g.oyelaran", "l.ferreira", "p.nakagawa", "m.sandoval", "j.whitcombe", "f.delacroix", "c.thibodeaux", "h.lindgren"]
        status1 = {E("f.delacroix"): "Quarantined", E("h.lindgren"): "FilteredAsSpam"}
        self._inbound(utc(2026, 10, 22, 13, 47, 1), phish_sender, [E(x) for x in wave1],
                      "Action required: complete your 2027 benefits enrollment by Friday", 24_318,
                      status=status1, msgid=PHISH_MSGID, from_ip=org.PHISH_IP)
        wave2 = ["t.brandvold", "s.mbeki", "e.castellanos", "b.kowalczyk", "v.ostrowski", "k.obuya"]
        status2 = {E("v.ostrowski"): "Quarantined", E("k.obuya"): "Quarantined"}
        self._inbound(utc(2026, 10, 23, 12, 15, 33), phish_sender, [E(x) for x in wave2],
                      "Final notice: benefits enrollment closes today", 41_906, status=status2,
                      msgid=PHISH_MSGID, from_ip=org.PHISH_IP)

    def case_c3(self):
        """Drawing package: the customer's share link, Monday afternoon, to the CNC programmer and the
        engineering manager."""
        E = self._E
        self._inbound(utc(2026, 10, 19, 20, 14, 9), "s.nordqvist@tidewater-propulsion.com", [E("r.halvorsen"), E("t.brandvold")],
                      "Q3 drawing package rev4 (share link, expires Friday)", 18_770)

    def case_c4(self):
        """Workbook to webmail: the controller sends the quarter-close workbook at 14:58 UTC on Thursday,
        the analyst forwards it to a personal address at 15:12, inside a burst of quarter-close chatter."""
        r = self.r
        E = self._E
        self._internal(utc(2026, 10, 22, 14, 58, 17), E("p.nakagawa"), [E("l.ferreira"), E("d.abernathy")],
                       "Q3 margin bridge v7 (final)", size=312_004)
        self._outbound(utc(2026, 10, 22, 15, 12, 40), E("l.ferreira"), f"lucasferreira.fin@{org.PERSONAL_WEBMAIL}",
                       "FW: Q3 margin bridge v7 (final)", 318_470)
        fin = [u for u in org.USERS if u.dept in ("FIN", "EXEC", "SAL")]
        for i in range(46):
            s = r.pick(fin)
            rc = r.sample([u for u in fin if u != s], r.randint(1, 3))
            self._internal(utc(2026, 10, 22, 15, 4, 0) + timedelta(seconds=r.randint(0, 1_080)), s.email, [u.email for u in rc],
                           r.pick(["RE: Q3 close checklist", "RE: Q3 margin bridge v7 (final)", "Accrual true-up", "RE: Budget variance notes",
                                   "FW: Capex request review", "Revenue cut-off list", "RE: Wire approval needed"]))

    def case_c5(self):
        """Remittance change: the supplier's legitimate invoice on Monday from its own server, then on
        Wednesday afternoon a follow-up with new remittance details relayed through an outsourced
        receivables firm."""
        E = self._E
        self._inbound(utc(2026, 10, 19, 15, 48, 30), "ar@pellstromtooling.com", [E("g.oyelaran")],
                      "Invoice 48811 for PO 2026-7702", 142_880, msgid=INVOICE_ORIGINAL_MSGID)
        self._inbound(utc(2026, 10, 21, 20, 2, 51), "ar@pellstromtooling.com", [E("g.oyelaran")],
                      "Invoice 48811 past due, updated remittance details", 96_344,
                      msgid=INVOICE_MSGID, from_ip=org.sender_ip("ledgerline-services.com"))

    # ------------------------------------------------------------------ build
    def build(self, cases, seed):
        """Five days of background, the week's shared messages, then the planted blocks in `cases`."""
        r = self.r
        for day in WORKDAYS:
            self.internal_day(day, r.randint(100, 125))
            self.external_day(day)
        with self._using(Rng(seed * 100 + 20)):
            self.planted_background()
        for i, case in enumerate(CASES_WITH_MAIL):
            if case in cases:
                with self._using(Rng(seed * 100 + 21 + i)):
                    getattr(self, f"case_{case}")()
        self.rows.sort(key=lambda d: (d["timestamp"], int(d["Index"])))
        for i, d in enumerate(self.rows, 1):
            d["Index"] = str(i)
        self.build_samples(cases, seed)
        return self.rows

    def stats(self):
        c = Counter(d["Status"] for d in self.rows)
        senders = Counter(d["SenderAddress"] for d in self.rows)
        sizes = sorted(int(d["Size"]) for d in self.rows)
        return {"rows": len(self.rows), "status": dict(c), "distinct_senders": len(senders),
                "distinct_recipients": len({d["RecipientAddress"] for d in self.rows}),
                "distinct_message_ids": len({d["MessageId"] for d in self.rows}),
                "size_median": sizes[len(sizes) // 2], "size_p90": sizes[int(len(sizes) * 0.9)],
                "first": self.rows[0]["timestamp"], "last": self.rows[-1]["timestamp"]}

    # ------------------------------------------------------------- .eml files
    def _exo_tail(self, received_dt, first_hop_host, first_hop_ip, mailfrom_domain, from_domain, spf, dkim, dmarc,
                  dkim_domain=None, compauth="pass", reason="100", scl="1", extra_hops=()):
        """Headers that Exchange Online stamps on an inbound message, newest first."""
        inner = self.r.pick(self._exo_hosts)
        mbx = self.r.pick(self._exo_hosts)
        ft_short = f"BN1NAM02FT0{self.r.randint(10, 60)}"
        ft = f"{ft_short}.eop-nam02.prod.protection.outlook.com"
        t0 = received_dt
        lines = [
            f"Received: from {inner}.namprd12.prod.outlook.com (2603:10b6:408:1a::{self.r.randint(10, 99)})\r\n"
            f" by {mbx}.namprd12.prod.outlook.com (2603:10b6:208:2c::{self.r.randint(10, 99)}) with Microsoft SMTP Server\r\n"
            f" (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.9253.14; {rfc2822(t0 + timedelta(seconds=4))}",
            f"Received: from {ft} (2603:10b6:408:1a:cafe::{self.r.randint(10, 99)})\r\n"
            f" by {inner}.namprd12.prod.outlook.com (2603:10b6:408:1a::{self.r.randint(10, 99)}) with Microsoft SMTP Server\r\n"
            f" (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.9253.14 via Frontend Transport; {rfc2822(t0 + timedelta(seconds=3))}",
            f"Authentication-Results: spf={spf} (sender IP is {first_hop_ip})\r\n smtp.mailfrom={mailfrom_domain}; dkim={dkim}"
            + (f" (signature was verified)\r\n header.d={dkim_domain or from_domain}" if dkim == "pass" else " (message not signed)\r\n header.d=none")
            + f"; dmarc={dmarc}\r\n action={'none' if dmarc != 'fail' else 'quarantine'} header.from={from_domain}; compauth={compauth} reason={reason}",
            f"Received-SPF: {spf.capitalize()} (protection.outlook.com: domain of {mailfrom_domain}"
            + (f" designates {first_hop_ip} as permitted sender)" if spf == "pass" else f" does not designate {first_hop_ip} as permitted sender)")
            + f" receiver=protection.outlook.com;\r\n client-ip={first_hop_ip}; helo={first_hop_host};",
            f"Received: from {first_hop_host} ({first_hop_ip}) by\r\n {ft_short}.mail.protection.outlook.com (10.13.{self.r.randint(1, 250)}.{self.r.randint(1, 250)}) with Microsoft SMTP\r\n"
            f" Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.9253.9 via Frontend Transport; {rfc2822(t0 + timedelta(seconds=2))}",
        ]
        lines += list(extra_hops)
        lines += [
            f"X-MS-Exchange-Organization-SCL: {scl}",
            f"X-MS-Exchange-Organization-Network-Message-Id: {uuid.UUID(int=self.r.getrandbits(128))}",
            f"X-MS-Exchange-Organization-AuthSource: {ft_short}.mail.protection.outlook.com",
            "X-MS-Exchange-Organization-AuthAs: Anonymous",
            f"X-Forefront-Antispam-Report: CIP:{first_hop_ip};CTRY:US;LANG:en;SCL:{scl};SRV:;IPV:NLI;SFV:{'SPM' if scl in ('5', '6') else 'NSPM'};"
            f"H:{first_hop_host};PTR:{first_hop_host};CAT:{'PHSH' if scl == '6' else 'NONE'};SFS:;DIR:INB;",
        ]
        return lines

    def _eml(self, headers, body):
        return ("\r\n".join(headers) + "\r\n\r\n" + body).encode("utf-8")

    def build_samples(self, cases, seed):
        """Raw .eml files for the dataset: the shared ones plus those belonging to `cases`."""
        for i, (name, scope, method) in enumerate(SAMPLES):
            if scope == "bg" or scope in cases:
                with self._using(Rng(seed * 100 + 40 + i)):
                    self.samples[name] = getattr(self, method)()

    def _sample_newsletter(self):
        esp_ip = org.sender_ip(org.ESP_DOMAIN)
        # supplier newsletter through the ESP (legitimate delegation).
        dt = utc(2026, 10, 20, 11, 30, 44)
        hdr = self._exo_tail(dt, "o3.ptr9124.brightpost-delivery.net", esp_ip, "bounce.brightpost-delivery.net",
                             "harwickalloys.com", "pass", "pass", "none", dkim_domain="brightpost-delivery.net",
                             compauth="pass", reason="109", scl="1",
                             extra_hops=[f"Received: from mta-c3.brightpost-delivery.net (localhost [127.0.0.1])\r\n by o3.ptr9124.brightpost-delivery.net (Postfix) with ESMTP id 4Zq8Bw2p1Hz6tP\r\n for <t.brandvold@kelsonite.com>; {rfc2822(dt + timedelta(seconds=1))}"])
        hdr += [
            "Return-Path: <bounce-6a1e2b3c-t.brandvold=kelsonite.com@bounce.brightpost-delivery.net>",
            "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=brightpost-delivery.net; s=bp2025;\r\n h=From:To:Subject:Date:Message-ID:List-Unsubscribe:Content-Type; bh=Wq0vU2mJvP0fS6hZt8KxQy1bYd8aQmQb2Tg3G1JfQyM=;\r\n b=ZmFrZS1zaWduYXR1cmUtZm9yLWEtc3ludGhldGljLWRhdGFzZXQtbm90LXZlcmlmaWFibGU=",
            "From: Harwick Alloys <news@harwickalloys.com>",
            "To: <t.brandvold@kelsonite.com>",
            "Subject: Harwick Alloys Monthly: October edition",
            f"Date: {rfc2822(dt)}",
            "Message-ID: <01000199f3b2c7d4-6a1e2b3c-4d5e-4f60-9a7b-8c9d0e1f2a3b-000000@brightpost-delivery.net>",
            "List-Unsubscribe: <https://click.brightpost-delivery.net/u/6a1e2b3c>, <mailto:unsubscribe-6a1e2b3c@bounce.brightpost-delivery.net>",
            "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
            "X-BP-Campaign: harwick-monthly-2026-10",
            "X-Mailer: Brightpost Campaigns 7.4",
            "X-Spam-Flag: YES",
            "X-Spam-Score: 5.1",
            "MIME-Version: 1.0",
            'Content-Type: multipart/alternative; boundary="----=_Part_8841_1770342817.1760960000000"',
        ]
        body = ("------=_Part_8841_1770342817.1760960000000\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
                "Harwick Alloys Monthly, October\r\n\r\nNew in stock: 17-4PH bar in 1.25 and 1.5 inch, 4140 pre-hard plate, and certified\r\n"
                "Inconel 718 round. Lead times on 15-5PH have improved to two weeks.\r\n\r\nRead the full edition: https://click.brightpost-delivery.net/c/6a1e2b3c/hw-oct\r\n\r\n"
                "You receive this because t.brandvold@kelsonite.com is an active account contact.\r\nUnsubscribe: https://click.brightpost-delivery.net/u/6a1e2b3c\r\n\r\n"
                "------=_Part_8841_1770342817.1760960000000\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
                "<html><body style=3D\"font-family:Arial\"><h2>Harwick Alloys Monthly</h2><p>New in stock: 17-4PH bar in 1.25 and 1.5 inch, 4140 pre-hard plate, and=\r\n certified Inconel 718 round.</p>"
                "<p><a href=3D\"https://click.brightpost-delivery.net/c/6a1e2b3c/hw-oct\">Read the full edition</a></p>"
                "<p style=3D\"font-size:11px;color:#888\">Sent to t.brandvold@kelsonite.com. <a href=3D\"https://click.brightpost-delivery.net/u/6a1e2b3c\">Unsubscribe</a></p></body></html>\r\n\r\n"
                "------=_Part_8841_1770342817.1760960000000--\r\n")
        return self._eml(hdr, body)

    def _sample_phish_wave2(self):
        # wave two of the enrollment phish, with the HTML attachment. Every check passes for the look-alike.
        dt = utc(2026, 10, 23, 12, 15, 33)
        hdr = self._exo_tail(dt, f"mail.{org.PHISH_DOMAIN}", org.PHISH_IP, org.PHISH_DOMAIN, org.PHISH_DOMAIN,
                             "pass", "pass", "pass", compauth="pass", reason="100", scl="1",
                             extra_hops=[f"Received: from vps-2217.{org.VPS_PROVIDER} (vps-2217.{org.VPS_PROVIDER} [{org.PHISH_IP}])\r\n by mail.{org.PHISH_DOMAIN} (Postfix) with ESMTPSA id 3B1E4C0A91\r\n for <s.mbeki@kelsonite.com>; {rfc2822(dt + timedelta(seconds=1))}"])
        hdr += [
            f"Return-Path: <hr-enrollment@{org.PHISH_DOMAIN}>",
            f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={org.PHISH_DOMAIN}; s=mail;\r\n h=From:Reply-To:To:Subject:Date:Message-ID:Content-Type; bh=J9n2pXz1l6q3W2bQ0dX8Y5kR7sT4uV6wA1bC2dE3fG4=;\r\n b=ZmFrZS1zaWduYXR1cmUtZm9yLWEtc3ludGhldGljLWRhdGFzZXQtbm90LXZlcmlmaWFibGU=",
            f"From: Kelsonite HR Benefits <hr-enrollment@{org.PHISH_DOMAIN}>",
            "Reply-To: kelsonite.benefits.desk@gmail.com",
            "To: <s.mbeki@kelsonite.com>",
            "Subject: Final notice: benefits enrollment closes today",
            f"Date: {rfc2822(dt)}",
            f"Message-ID: {PHISH_MSGID}",
            "X-Mailer: PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)",
            "X-Priority: 1 (Highest)",
            "MIME-Version: 1.0",
            'Content-Type: multipart/mixed; boundary="b1_e2b6a8c4f1d94f0d9a7b6c5d4e3f2a1b"',
        ]
        body = ("--b1_e2b6a8c4f1d94f0d9a7b6c5d4e3f2a1b\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
                "<html><body style=3D\"font-family:Segoe UI,Arial\"><p>Hello,</p><p>Our records show you have <b>not completed</b> your 2027 benefits=\r\n enrollment. "
                "Enrollment closes <b>today at 5:00 PM</b>. Employees who do not confirm their elections will default to no coverage.</p>"
                f"<p><a href=3D\"https://{org.PHISH_DOMAIN}/enroll/confirm?e=3Ds.mbeki\">Complete enrollment</a></p>"
                "<p>If the link does not open, use the attached secure enrollment form.</p><p>Kelsonite HR Benefits Team</p></body></html>\r\n\r\n"
                "--b1_e2b6a8c4f1d94f0d9a7b6c5d4e3f2a1b\r\nContent-Type: text/html; name=\"Enrollment_Form_2027.htm\"\r\nContent-Transfer-Encoding: base64\r\n"
                "Content-Disposition: attachment; filename=\"Enrollment_Form_2027.htm\"\r\n\r\n"
                "PGh0bWw+PGhlYWQ+PHRpdGxlPkJlbmVmaXRzIEVucm9sbG1lbnQ8L3RpdGxlPjwvaGVhZD48Ym9keT48c2NyaXB0PnZhciBwPSJhSFIwY0hNNkx5OXJaV3h6YjI1cGRHVXRZbVZ1WldacGRITXRjRzl5ZEdGc0xtTnZi\r\n"
                "UzlsYm5KdmJHd3ZZMjl1Wm1seWJUOW1iM0p0UFRFPSI7d2luZG93LmxvY2F0aW9uPWF0b2IocCk7PC9zY3JpcHQ+PHA+TG9hZGluZyBzZWN1cmUgZm9ybS4uLjwvcD48L2JvZHk+PC9odG1sPg==\r\n\r\n"
                "--b1_e2b6a8c4f1d94f0d9a7b6c5d4e3f2a1b--\r\n")
        return self._eml(hdr, body)

    def _sample_erp_notice(self):
        # the ERP system's own notification.
        dt = utc(2026, 10, 21, 13, 15, 6)
        fl_ip = org.sender_ip("forgeline-erp.com")
        hdr = self._exo_tail(dt, "notify-us2.forgeline-erp.com", fl_ip, "forgeline-erp.com", "forgeline-erp.com",
                             "pass", "pass", "pass", scl="-1")
        hdr += [
            "Return-Path: <noreply@forgeline-erp.com>",
            "From: Forgeline ERP <noreply@forgeline-erp.com>",
            "To: Grace Oyelaran <g.oyelaran@kelsonite.com>",
            "Subject: PO 2026-7741 approval required",
            f"Date: {rfc2822(dt)}",
            "Message-ID: <FL-NOTIFY-2026-7741-00412@forgeline-erp.com>",
            "X-Mailer: Forgeline Notifier 3.1 (System.Net.Mail)",
            "X-Forgeline-Tenant: kelsonite",
            "X-Forgeline-Event: po.approval.requested",
            "Auto-Submitted: auto-generated",
            "MIME-Version: 1.0",
            "Content-Type: text/plain; charset=utf-8",
            "Content-Transfer-Encoding: quoted-printable",
        ]
        body = ("Purchase order 2026-7741 (Carbide Direct, $4,812.50) is waiting for your approval.\r\n\r\n"
                "Open in Forgeline: https://portal.forgeline-erp.com/kelsonite/po/2026-7741\r\n\r\n"
                "This message was generated automatically. Replies are not monitored.\r\n")
        return self._eml(hdr, body)

    def _sample_invoice_relay(self):
        # supplier invoice forwarded through an outsourced AR tenant, SPF softfail, new remittance details.
        dt = utc(2026, 10, 21, 20, 2, 51)
        ll_ip = org.sender_ip("ledgerline-services.com")
        hdr = self._exo_tail(dt, "mail.ledgerline-services.com", ll_ip, "pellstromtooling.com", "pellstromtooling.com",
                             "softfail", "none", "none", compauth="fail", reason="001", scl="1",
                             extra_hops=[
                                 f"Received: from relay2.ledgerline-services.com (relay2.ledgerline-services.com [{ll_ip}])\r\n by mail.ledgerline-services.com (Postfix) with ESMTPS id 1F9D8A2C33\r\n for <g.oyelaran@kelsonite.com>; {rfc2822(dt + timedelta(seconds=1))}",
                                 f"Received: from ARWIN-07.ledgerline.local (10.12.4.37) by relay2.ledgerline-services.com with Microsoft SMTP Server id 15.2.1544.4; {rfc2822(dt - timedelta(seconds=40))}",
                                 f"Received: from outbound.pellstromtooling.com ([{org.sender_ip('pellstromtooling.com')}]) by relay2.ledgerline-services.com with ESMTPS id 7c2b1e9a; {rfc2822(dt - timedelta(minutes=32))}",
                                 f"Received: from PT-EXCH01.pellstrom.local (172.16.8.21) by outbound.pellstromtooling.com with Microsoft SMTP Server id 15.1.2507.44; {rfc2822(dt - timedelta(minutes=33))}",
                             ])
        hdr += [
            "Return-Path: <ar@pellstromtooling.com>",
            "From: Pellstrom Tooling AR <ar@pellstromtooling.com>",
            "Reply-To: pellstrom.ar@ledgerline-services.com",
            "To: <g.oyelaran@kelsonite.com>",
            "Subject: Invoice 48811 past due, updated remittance details",
            f"Date: {rfc2822(dt - timedelta(minutes=33))}",
            "Message-ID: <CAK3xP9=7d1q@mail.ledgerline-services.com>",
            f"In-Reply-To: {INVOICE_ORIGINAL_MSGID}",
            f"References: {INVOICE_ORIGINAL_MSGID}",
            "X-Mailer: Microsoft Outlook 16.0",
            "MIME-Version: 1.0",
            'Content-Type: multipart/mixed; boundary="----=_NextPart_000_0A1B_01DC2F6E.9B3C4D50"',
        ]
        body = ("------=_NextPart_000_0A1B_01DC2F6E.9B3C4D50\r\nContent-Type: text/plain; charset=\"us-ascii\"\r\nContent-Transfer-Encoding: 7bit\r\n\r\n"
                "Grace,\r\n\r\nInvoice 48811 (PO 2026-7702) is now 2 days past terms. Please note our receivables moved to Ledgerline\r\n"
                "Services this month, so the remittance account on the attached copy has changed. Kindly update your records\r\n"
                "and confirm the payment date.\r\n\r\nRegards,\r\nPellstrom Tooling Accounts Receivable\r\n\r\n"
                "------=_NextPart_000_0A1B_01DC2F6E.9B3C4D50\r\nContent-Type: application/pdf; name=\"Invoice_48811_remit_update.pdf\"\r\nContent-Transfer-Encoding: base64\r\n"
                "Content-Disposition: attachment; filename=\"Invoice_48811_remit_update.pdf\"\r\n\r\n"
                "JVBERi0xLjQKJcfsj6IKMSAwIG9iago8PC9UeXBlL0NhdGFsb2cvUGFnZXMgMiAwIFI+PgplbmRvYmoKMiAwIG9iago8PC9UeXBlL1BhZ2VzL0tpZHNbMyAwIFJdL0NvdW50IDE+PgplbmRvYmoK\r\n"
                "MyAwIG9iago8PC9UeXBlL1BhZ2UvUGFyZW50IDIgMCBSL01lZGlhQm94WzAgMCA2MTIgNzkyXT4+CmVuZG9iagp0cmFpbGVyCjw8L1Jvb3QgMSAwIFI+PgolJUVPRgo=\r\n\r\n"
                "------=_NextPart_000_0A1B_01DC2F6E.9B3C4D50--\r\n")
        return self._eml(hdr, body)

    def _sample_coo_spoof(self):
        # a spoof of the COO, failed by DMARC reject policy and quarantined.
        dt = utc(2026, 10, 22, 16, 40, 27)
        sp_ip = org.sender_ip("docshare-secure.top")
        hdr = self._exo_tail(dt, "mail.docshare-secure.top", sp_ip, "docshare-secure.top", "kelsonite.com",
                             "pass", "none", "fail", compauth="fail", reason="000", scl="6")
        hdr += [
            "Return-Path: <bounce@docshare-secure.top>",
            "From: Fiona Delacroix <f.delacroix@kelsonite.com>",
            "Reply-To: fiona.delacroix.office@gmail.com",
            "To: <p.nakagawa@kelsonite.com>",
            "Subject: Quick task",
            f"Date: {rfc2822(dt)}",
            "Message-ID: <9f0c2e7a1b3d4c5e6f708192a3b4c5d6@mail.docshare-secure.top>",
            "X-Mailer: Microsoft Office Outlook 12.0",
            "X-Originating-IP: [" + sp_ip + "]",
            "MIME-Version: 1.0",
            "Content-Type: text/plain; charset=utf-8",
            "Content-Transfer-Encoding: 8bit",
        ]
        body = ("Priya, are you at your desk? I need you to handle a vendor payment before 1pm, I am in meetings and can only\r\n"
                "reply by email. Let me know as soon as you see this.\r\n\r\nFiona\r\nSent from my iPhone\r\n")
        return self._eml(hdr, body)
