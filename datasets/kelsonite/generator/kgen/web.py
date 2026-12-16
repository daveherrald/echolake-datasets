"""Squid access log for KC-PRX01, the week's web egress for every Kelsonite host."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

from . import org
from .util import WORKDAYS, Rng, day_local, squid_line, utc

ERROR_PAGE = (3650, 4300)  # Squid's 403 page, in bytes
CASES_WITH_WEB = ("c1", "c2", "c3", "c4")  # c5 leaves no trace in the proxy log


def _hours(user):
    a, b = user.hours.split("-")
    return _hf(a), _hf(b)


def _hf(s):
    h, m = s.split(":")
    return int(h) + int(m) / 60


class WebGen:
    def __init__(self, rng: Rng):
        self.r = rng
        self.rows = []  # (ts_float, line)
        self.by_cat = {}
        for host, cat, scheme, w in org.DESTINATIONS:
            self.by_cat.setdefault(cat, []).append((host, scheme, w))
        self.by_cat["cdn"] = [(h, "https", w) for h, w in org.CDN_HOSTS]

    # ----------------------------------------------------------------- picking
    def _tail_host(self):
        r = self.r
        return f"{r.pick(org.TAIL_PREFIX)}.{r.pick(org.TAIL_WORDS)}{r.pick(org.TAIL_SUFFIX)}.{r.pick(org.TAIL_TLD)}"

    def _pick(self, dept):
        r = self.r
        mix = dict(org.DEPT_MIX[dept])
        mix.update({"m365": 60, "telemetry": 10, "pki": 6, "update": 5, "denied": 4, "tail": 5})
        cat = r.weighted(list(mix), list(mix.values()))
        if cat == "tail":
            return self._tail_host(), ("https" if r.maybe(0.85) else "http"), "tail"
        if cat == "denied":
            cat = r.weighted(["streaming", "webmail", "social", "personal-storage"], [5, 4, 4, 2])
        hosts = self.by_cat[cat]
        host, scheme, _ = r.weighted(hosts, [h[2] for h in hosts])
        return host, scheme, cat

    # --------------------------------------------------------------- emitting
    def _emit(self, ts, client, user, dest, scheme, cat, path=None, force=None):
        """Append one access.log line. `force` overrides (result, status, bytes, duration_ms, mime)."""
        r = self.r
        peer = org.dest_ip(dest, cat)
        denied = cat in org.DENIED_CATEGORIES
        if force:
            result, status, nbytes, dur, mime = force
            hier, hpeer = ("HIER_NONE", "-") if result == "TCP_DENIED" else ("HIER_DIRECT", peer)
            if scheme == "https":
                method, url = "CONNECT", f"{dest}:443"
            else:
                method, url = "GET", f"http://{dest}{path or '/'}"
            if result == "TCP_DENIED":
                mime = "text/html"
            self.rows.append((ts, squid_line(ts, dur, client, result, status, nbytes, method, url, user, hier, hpeer, mime)))
            return
        if scheme == "https":
            method, url, mime = "CONNECT", f"{dest}:443", "-"
            if denied:
                result, status, nbytes, dur, hier, hpeer, mime = "TCP_DENIED", 403, r.randint(*ERROR_PAGE), r.randint(0, 3), "HIER_NONE", "-", "text/html"
            else:
                roll = r.random()
                if roll < 0.03:
                    result, status = "TCP_TUNNEL_ABORTED", 200
                    nbytes, dur = r.randint(0, 900), r.randint(50, 4000)
                elif roll < 0.035:
                    result, status, nbytes, dur, mime = "TCP_MISS", 503, r.randint(3800, 4400), r.randint(1000, 21000), "text/html"
                else:
                    result, status = "TCP_TUNNEL", 200
                    if cat == "m365" and r.maybe(0.25):
                        dur = r.randint(45_000, 900_000)
                        nbytes = r.lognormal_int(12_000, 1.2, 800, 4_000_000)
                    else:
                        dur = r.lognormal_int(9_000, 1.4, 40, 3_600_000)
                        nbytes = r.lognormal_int(5_500, 1.7, 300, 60_000_000)
                hier, hpeer = "HIER_DIRECT", peer
        else:
            method = "GET"
            path = path or self._http_path(dest, cat)
            url = f"http://{dest}{path}"
            if denied:
                result, status, nbytes, dur, hier, hpeer, mime = "TCP_DENIED", 403, r.randint(*ERROR_PAGE), r.randint(0, 3), "HIER_NONE", "-", "text/html"
            else:
                hier, hpeer = "HIER_DIRECT", peer
                result, status, nbytes, dur, mime = self._http_result(dest, cat, path)
                if result in ("TCP_HIT", "TCP_MEM_HIT"):
                    hier, hpeer = "HIER_NONE", "-"
        self.rows.append((ts, squid_line(ts, dur, client, result, status, nbytes, method, url, user, hier, hpeer, mime)))

    def _http_path(self, dest, cat):
        r = self.r
        if cat == "update":
            if dest.startswith("ctldl"):
                return r.pick(["/msdownload/update/v3/static/trustedr/en/authrootstl.cab",
                               "/msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab",
                               "/msdownload/update/v3/static/trustedr/en/pinrulesstl.cab"])
            return f"/d/msdownload/update/software/secu/2026/10/windows11.0-kb50{r.randint(40000, 49999)}-x64_{r.randrange(16**8):08x}.cab"
        if cat == "pki":
            if "crl" in dest:
                return r.pick(["/DigiCertGlobalRootG2.crl", "/DigiCertTLSRSASHA2562020CA1-1.crl", "/sha2-ha-server-g6.crl"])
            return f"/{r.pick(['MFEwTzBNMEswSTAJBgUrDgMCGgUABBS', 'MFMwUTBPME0wSzAJBgUrDgMCGgUABBQ', 'MEowSDBGMEQwQjAJBgUrDgMCGgUABBS'])}{r.randrange(16**12):012x}"
        if dest == "www.msftconnecttest.com":
            return "/connecttest.txt"
        return r.pick(["/", "/index.html", "/news/", f"/articles/{r.randint(1000, 99999)}", "/favicon.ico",
                       f"/assets/app.{r.randrange(16**6):06x}.js", "/css/site.css", f"/img/{r.pick(org.TAIL_WORDS)}.png"])

    def _http_result(self, dest, cat, path):
        r = self.r
        if cat == "update":
            if path.endswith(".cab") and "trustedr" in path:
                return r.weighted([("TCP_REFRESH_UNMODIFIED", 304, r.randint(280, 420), r.randint(60, 400), "application/vnd.ms-cab-compressed"),
                                   ("TCP_HIT", 200, r.randint(60_000, 190_000), r.randint(2, 40), "application/vnd.ms-cab-compressed"),
                                   ("TCP_MISS", 200, r.randint(60_000, 190_000), r.randint(300, 2500), "application/vnd.ms-cab-compressed")], [6, 3, 2])
            size = r.lognormal_int(4_000_000, 1.1, 90_000, 28_000_000)
            return r.weighted([("TCP_MISS", 200, size, int(size / r.randint(900, 4000)) + 200, "application/vnd.ms-cab-compressed"),
                               ("TCP_HIT", 200, size, r.randint(20, 900), "application/vnd.ms-cab-compressed"),
                               ("TCP_MISS", 206, int(size * r.uniform(0.1, 0.6)), r.randint(800, 60_000), "application/vnd.ms-cab-compressed")], [6, 3, 1])
        if cat == "pki":
            if "crl" in dest:
                return r.weighted([("TCP_MISS", 200, r.randint(400, 4_000), r.randint(40, 300), "application/pkix-crl"),
                                   ("TCP_HIT", 200, r.randint(400, 4_000), r.randint(1, 20), "application/pkix-crl"),
                                   ("TCP_REFRESH_UNMODIFIED", 304, r.randint(250, 380), r.randint(30, 200), "application/pkix-crl")], [4, 4, 2])
            return r.weighted([("TCP_MISS", 200, r.randint(420, 1_900), r.randint(30, 400), "application/ocsp-response"),
                               ("TCP_HIT", 200, r.randint(420, 1_900), r.randint(1, 25), "application/ocsp-response")], [6, 4])
        if dest == "www.msftconnecttest.com":
            return "TCP_MISS", 200, r.randint(240, 320), r.randint(15, 120), "text/plain"
        # ordinary clear-text web
        if path.endswith(".png"):
            return "TCP_MISS", 200, r.lognormal_int(18_000, 1.1, 900, 400_000), r.randint(40, 900), "image/png"
        if path.endswith(".js"):
            return r.weighted([("TCP_MISS", 200, r.lognormal_int(40_000, 0.9, 2_000, 900_000), r.randint(40, 900), "application/javascript"),
                               ("TCP_HIT", 200, r.lognormal_int(40_000, 0.9, 2_000, 900_000), r.randint(1, 30), "application/javascript")], [6, 4])
        if path.endswith(".css"):
            return "TCP_MISS", 200, r.lognormal_int(22_000, 0.9, 900, 300_000), r.randint(40, 700), "text/css"
        if path.endswith("favicon.ico"):
            return r.weighted([("TCP_MISS", 200, r.randint(300, 5_000), r.randint(30, 400), "image/x-icon"),
                               ("TCP_HIT", 200, r.randint(300, 5_000), r.randint(1, 20), "image/x-icon"),
                               ("TCP_MISS", 404, r.randint(300, 1_600), r.randint(30, 400), "text/html")], [5, 3, 2])
        return r.weighted([("TCP_MISS", 200, r.lognormal_int(14_000, 1.2, 600, 900_000), r.lognormal_int(220, 0.9, 20, 9_000), "text/html"),
                           ("TCP_MISS", 301, r.randint(300, 700), r.randint(30, 400), "text/html"),
                           ("TCP_MISS", 404, r.randint(400, 3_000), r.randint(30, 400), "text/html"),
                           ("TCP_MISS_ABORTED", 0, 0, r.randint(5_000, 40_000), "-"),
                           ("TCP_REFRESH_UNMODIFIED", 304, r.randint(250, 400), r.randint(20, 300), "text/html")], [78, 6, 5, 3, 8])

    # ----------------------------------------------------------------- people
    def user_day(self, user, host, day):
        r = self.r
        start_h, end_h = _hours(user)
        start = day_local(day, 0) + timedelta(hours=start_h + r.gauss(0, 0.2))
        end = day_local(day, 0) + timedelta(hours=end_h + r.gauss(0, 0.3))
        # background chatter from the moment the machine wakes until it sleeps
        t = start - timedelta(minutes=r.randint(10, 40))
        while t < end + timedelta(minutes=r.randint(20, 90)):
            dest, scheme, cat = self._pick_bg()
            self._emit(t.timestamp() + r.random(), host.ip, user.proxy_user, dest, scheme, cat)
            t += timedelta(seconds=r.randint(150, 540))
        # interactive sessions
        n_sessions = r.randint(7, 16)
        total = (end - start).total_seconds()
        for _ in range(n_sessions):
            offset = r.uniform(0, total)
            s0 = start + timedelta(seconds=offset)
            local_hour = ((s0 + timedelta(hours=-5)).hour)
            if local_hour in (12,) and r.maybe(0.6):
                continue  # lunch
            n = r.lognormal_int(18, 0.8, 3, 90)
            t = s0
            for _i in range(n):
                dest, scheme, cat = self._pick(user.dept)
                self._emit(t.timestamp() + r.random(), host.ip, user.proxy_user, dest, scheme, cat)
                if r.maybe(0.7):
                    t += timedelta(seconds=r.uniform(0, 2.5))
                else:
                    t += timedelta(seconds=r.lognormal_int(8, 1.0, 1, 240))
        # habits: a few people poke at blocked categories every day
        habit = {"k.obuya": ("open.spotify.com", 18), "n.adeyemi": ("www.youtube.com", 14),
                 "j.whitcombe": ("www.facebook.com", 10), "v.ostrowski": ("www.youtube.com", 9),
                 "b.kowalczyk": ("mail.yahoo.com", 7), "s.mbeki": ("www.reddit.com", 9),
                 "h.lindgren": ("www.instagram.com", 8), "e.castellanos": ("mail.google.com", 6),
                 "c.thibodeaux": ("www.netflix.com", 4), "y.petrosyan": ("www.reddit.com", 6)}
        if user.login in habit:
            dest, n = habit[user.login]
            cat = [c for h, c, s, w in org.DESTINATIONS if h == dest][0]
            t = start + timedelta(minutes=r.randint(5, 240))
            for _ in range(r.randint(n - 3, n + 6)):
                self._emit(t.timestamp() + r.random(), host.ip, user.proxy_user, dest, "https", cat)
                t += timedelta(seconds=r.lognormal_int(600, 1.2, 5, 14_000))

    def _pick_bg(self):
        r = self.r
        cat = r.weighted(["m365", "telemetry", "pki", "update", "cdn"], [55, 22, 10, 8, 5])
        hosts = self.by_cat[cat]
        host, scheme, _ = r.weighted(hosts, [h[2] for h in hosts])
        return host, scheme, cat

    # ---------------------------------------------------------------- servers
    def servers(self):
        r = self.r
        wsus = org.HOST_BY_NAME["KC-WSUS01"]
        dc = org.HOST_BY_NAME["KC-DC01"]
        erp = org.HOST_BY_NAME["KC-ERP01"]
        fs = org.HOST_BY_NAME["KC-FS01"]
        t = utc(2026, 10, 19, 0, r.randint(2, 50))
        end = utc(2026, 10, 24, 0, 0)
        while t < end:
            # WSUS hourly sync
            for _ in range(r.randint(1, 5)):
                self._emit(t.timestamp() + r.random(), wsus.ip, "-", "download.windowsupdate.com", "http", "update")
            self._emit(t.timestamp() + 20 + r.random(), wsus.ip, "-", "fe3cr.delivery.mp.microsoft.com", "https", "update")
            t += timedelta(minutes=r.randint(55, 68))
        t = utc(2026, 10, 19, 0, r.randint(2, 50))
        while t < end:
            self._emit(t.timestamp() + r.random(), dc.ip, "-", "ctldl.windowsupdate.com", "http", "update")
            self._emit(t.timestamp() + 3 + r.random(), dc.ip, "-", "ocsp.digicert.com", "http", "pki")
            self._emit(t.timestamp() + 7 + r.random(), fs.ip, "-", "definitionupdates.microsoft.com", "https", "update")
            t += timedelta(minutes=r.randint(110, 135))
        t = utc(2026, 10, 19, 0, r.randint(0, 14))
        while t < end:
            self._emit(t.timestamp() + r.random(), erp.ip, "svc-erp@KELSONITE.LOCAL", "api.forgeline-erp.com", "https", "business")
            t += timedelta(minutes=r.randint(14, 16))

    # --------------------------------------------------------------- planted
    # Each planted sequence draws from its own generator, so the lines it writes are the same in
    # every dataset that includes it, whatever else that dataset carries.

    def _em(self, r, ts, login, dest, scheme, cat, result, status, nbytes, dur, mime="-", path=None):
        u = org.USER_BY_LOGIN[login]
        self._emit(ts.timestamp() + r.random(), org.HOST_BY_NAME[u.host].ip, u.proxy_user, dest, scheme, cat,
                   path=path, force=(result, status, nbytes, dur, mime))

    def planted_background(self, r):
        """Noise every dataset carries. A search toolbar on the shift lead's workstation calls home every
        five minutes all week. It was allowed for forty minutes on Monday morning until the adware
        category caught it, and it is the most blocked destination of the week by a wide margin."""
        em = self._em
        pup_q = "/p.gif?v=3.2.1&u=7c1f2e9a4b"
        t = utc(2026, 10, 19, 10, 31, 4)
        allowed_until = utc(2026, 10, 19, 11, 12)
        while t < utc(2026, 10, 23, 20, 5):
            lh = (t + timedelta(hours=-5)).hour
            if 5 <= lh < 16:
                if t < allowed_until:
                    em(r, t, "n.adeyemi", org.PUP_DOMAIN, "http", "tail", "TCP_MISS", 200, 43, r.randint(60, 240), "image/gif", pup_q)
                else:
                    em(r, t, "n.adeyemi", org.PUP_DOMAIN, "http", "adware", "TCP_DENIED", 403, r.randint(3_880, 3_930), 0, "text/html", pup_q)
            t += timedelta(seconds=r.randint(290, 310))

    def case_c1(self, r):
        """Enrollment phish. Tuesday: the reconnaissance message's link is opened once by HR. Thursday:
        HR opens and closes the page, the senior accountant opens it, submits the form, and gets the
        second-stage redirect; the category feed update at 14:05 UTC turns the domain to phishing and
        every request after it is denied, including accounts payable's click at 14:21."""
        em = self._em
        em(r, utc(2026, 10, 20, 16, 3, 41), "j.whitcombe", org.RECON_DOMAIN, "https", "tail", "TCP_TUNNEL", 200, 7_912, 9_400)
        em(r, utc(2026, 10, 22, 13, 52, 10), "m.sandoval", org.PHISH_DOMAIN, "https", "tail", "TCP_TUNNEL", 200, 4_102, 4_800)
        em(r, utc(2026, 10, 22, 13, 58, 41), "d.abernathy", org.PHISH_DOMAIN, "https", "tail", "TCP_TUNNEL", 200, 61_440, 38_112)
        em(r, utc(2026, 10, 22, 13, 58, 44), "d.abernathy", org.PHISH_DOMAIN, "http", "tail", "TCP_MISS", 200, 1_150, 212, "image/x-icon", "/favicon.ico")
        em(r, utc(2026, 10, 22, 13, 59, 2), "d.abernathy", org.PHISH_DOMAIN, "https", "tail", "TCP_TUNNEL", 200, 9_870, 21_040)
        em(r, utc(2026, 10, 22, 13, 59, 30), "d.abernathy", org.PHISH_DOMAIN, "http", "tail", "TCP_HIT", 200, 1_150, 4, "image/x-icon", "/favicon.ico")
        em(r, utc(2026, 10, 22, 13, 59, 31), "d.abernathy", org.PHISH_DOMAIN, "https", "tail", "TCP_TUNNEL", 200, 3_210, 6_020)
        # 14:05 UTC the category feed update lands on the proxy; the registrable domain is now phishing.
        em(r, utc(2026, 10, 22, 14, 10, 33, 118), "d.abernathy", org.PHISH_CDN, "https", "phishing", "TCP_DENIED", 403, 3_902, 0)
        em(r, utc(2026, 10, 22, 14, 10, 33, 640), "d.abernathy", org.PHISH_CDN, "https", "phishing", "TCP_DENIED", 403, 3_902, 0)
        for secs in (67, 135, 220, 362, 588):
            em(r, utc(2026, 10, 22, 14, 10, 33) + timedelta(seconds=secs), "d.abernathy", org.PHISH_DOMAIN, "https", "phishing", "TCP_DENIED", 403, r.randint(3_880, 3_930), r.randint(0, 2))
        em(r, utc(2026, 10, 22, 14, 21, 5), "g.oyelaran", org.PHISH_DOMAIN, "https", "phishing", "TCP_DENIED", 403, 3_902, 0)
        em(r, utc(2026, 10, 22, 14, 21, 6), "g.oyelaran", org.PHISH_DOMAIN, "https", "phishing", "TCP_DENIED", 403, 3_902, 0)
        em(r, utc(2026, 10, 22, 14, 23, 48), "g.oyelaran", org.PHISH_DOMAIN, "http", "phishing", "TCP_DENIED", 403, 3_902, 0, "text/html", "/favicon.ico")

    def case_c2(self, r):
        """CAD plug-in installer. Wednesday afternoon the process engineer reads a forum thread, visits the
        real vendor and its licensing portal, then fetches a plug-in installer over plain HTTP from a
        look-alike of the vendor, twice; the second fetch is a cache hit."""
        em = self._em
        em(r, utc(2026, 10, 21, 19, 12, 30), "a.quintero", "www.cadtalk-forum.net", "https", "reference", "TCP_TUNNEL", 200, 182_440, 540_000)
        em(r, utc(2026, 10, 21, 19, 20, 11), "a.quintero", "www.burrmillcad.com", "https", "business", "TCP_TUNNEL", 200, 96_310, 190_000)
        em(r, utc(2026, 10, 21, 19, 27, 2), "a.quintero", "licensing.burrmillcad.com", "https", "business", "TCP_TUNNEL", 200, 14_208, 38_000)
        em(r, utc(2026, 10, 21, 19, 33, 50), "a.quintero", org.LOOKALIKE_DOMAIN, "http", "tail", "TCP_MISS", 200, 2_118, 310, "text/html", "/plugins/")
        msi = "/plugins/bm-toolpath-helper-2.4.1.msi"
        em(r, utc(2026, 10, 21, 19, 34, 7), "a.quintero", org.LOOKALIKE_DOMAIN, "http", "tail", "TCP_MISS", 200, 3_407_872, 6_204, "application/x-msi", msi)
        em(r, utc(2026, 10, 21, 19, 41, 52), "a.quintero", org.LOOKALIKE_DOMAIN, "http", "tail", "TCP_HIT", 200, 3_407_872, 312, "application/x-msi", msi)

    def case_c3(self, r):
        """Drawing package. The customer's share link arrives by mail on Monday afternoon; on Tuesday the
        CNC programmer opens the share page, downloads the 47 MB archive, and a download manager
        resumes it three times with range requests."""
        em = self._em
        em(r, utc(2026, 10, 20, 14, 40, 12), "r.halvorsen", org.FILESHARE_DOMAIN, "https", "file-transfer", "TCP_TUNNEL", 200, 48_212, 61_000)
        zip_path = "/dl/7f3a9c1e/Q3_Drawings_rev4.zip?t=1b9e2d4c"
        em(r, utc(2026, 10, 20, 15, 2, 5), "r.halvorsen", org.FILESHARE_DOMAIN, "http", "file-transfer", "TCP_MISS", 200, 47_316_992, 412_338, "application/zip", zip_path)
        em(r, utc(2026, 10, 20, 15, 31, 48), "r.halvorsen", org.FILESHARE_DOMAIN, "http", "file-transfer", "TCP_MISS", 206, 12_582_912, 95_120, "application/zip", zip_path)
        em(r, utc(2026, 10, 20, 15, 33, 2), "r.halvorsen", org.FILESHARE_DOMAIN, "http", "file-transfer", "TCP_MISS", 206, 8_388_608, 61_904, "application/zip", zip_path)
        em(r, utc(2026, 10, 20, 16, 5, 27), "r.halvorsen", org.FILESHARE_DOMAIN, "http", "file-transfer", "TCP_MISS", 206, 20_971_520, 168_377, "application/zip", zip_path)

    def case_c4(self, r):
        """Workbook to webmail. Half an hour after mailing the quarter-close workbook to a personal
        address, the analyst tries a personal storage site three times and is denied each time."""
        em = self._em
        for s in (0, 9, 31):
            em(r, utc(2026, 10, 22, 15, 40, 12 + s), "l.ferreira", "www.driftbin.io", "https", "personal-storage", "TCP_DENIED", 403, r.randint(3_880, 3_930), 0)

    # ------------------------------------------------------------------ build
    def build(self, cases, seed):
        """Background for every host and server, the week's noise, then the planted sequences in `cases`."""
        for u in org.USERS:
            h = org.HOST_BY_NAME[u.host]
            for day in WORKDAYS:
                self.user_day(u, h, day)
        self.servers()
        self.planted_background(Rng(seed * 100 + 1))
        for i, case in enumerate(CASES_WITH_WEB):
            if case in cases:
                getattr(self, f"case_{case}")(Rng(seed * 100 + 2 + i))
        self.rows.sort(key=lambda x: x[0])
        return [line for _, line in self.rows]

    def stats(self):
        c = Counter()
        hosts = set()
        clients = set()
        for _, line in self.rows:
            parts = line.split()
            c[parts[3]] += 1
            c["method:" + parts[5]] += 1
            u = parts[6][7:] if parts[6].startswith("http://") else parts[6]
            hosts.add(u.split("/")[0].split(":")[0])
            clients.add(parts[2])
        denied = sum(v for k, v in c.items() if k.startswith("TCP_DENIED"))
        return {"lines": len(self.rows), "distinct_destinations": len(hosts), "distinct_clients": len(clients),
                "denied": denied, "denied_share": round(denied / max(1, len(self.rows)), 4),
                "first": self.rows[0][1].split()[0], "last": self.rows[-1][1].split()[0],
                "results": dict(c)}
