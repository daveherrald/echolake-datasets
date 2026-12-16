"""Shared helpers: deterministic randomness, time, addressing, formatting."""

from __future__ import annotations

import gzip
import io
import math
import random
from datetime import datetime, timedelta, timezone

# The dataset covers one working week, Monday 2026-10-19 through Friday 2026-10-23, in UTC.
WINDOW_START = datetime(2026, 10, 19, 0, 0, tzinfo=timezone.utc)
WINDOW_END = datetime(2026, 10, 24, 0, 0, tzinfo=timezone.utc)
WORKDAYS = [WINDOW_START + timedelta(days=i) for i in range(5)]
# Kelsonite sits in America/Chicago. The window is inside daylight time, so local = UTC-5.
LOCAL_OFFSET = timedelta(hours=-5)


def utc(y, mo, d, h=0, mi=0, s=0, ms=0):
    return datetime(y, mo, d, h, mi, s, ms * 1000, tzinfo=timezone.utc)


def local(y, mo, d, h, mi=0, s=0, ms=0):
    """A wall-clock time in Chicago, returned as UTC."""
    return utc(y, mo, d, h, mi, s, ms) - LOCAL_OFFSET


def day_local(day, h, mi=0, s=0, ms=0):
    """Wall-clock time on a given UTC-midnight day."""
    return day + timedelta(hours=h, minutes=mi, seconds=s, milliseconds=ms) - LOCAL_OFFSET


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_ms(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def rfc2822(dt):
    return dt.strftime("%a, %d %b %Y %H:%M:%S +0000")


def rfc2822_local(dt):
    l = dt + LOCAL_OFFSET
    return l.strftime("%a, %d %b %Y %H:%M:%S -0500")


class Rng(random.Random):
    """random.Random with a few distribution helpers."""

    def lognormal_int(self, median, sigma, lo=1, hi=None):
        v = int(round(math.exp(self.gauss(math.log(median), sigma))))
        v = max(lo, v)
        if hi is not None:
            v = min(hi, v)
        return v

    def weighted(self, items, weights):
        return self.choices(items, weights=weights, k=1)[0]

    def pick(self, seq):
        return seq[self.randrange(len(seq))]

    def maybe(self, p):
        return self.random() < p

    def jitter_dt(self, dt, seconds):
        return dt + timedelta(seconds=self.uniform(0, seconds))


class IpPool:
    """Hands out RFC 5737 documentation addresses to invented external hosts, deterministically.

    192.0.2.0/24 low half is used for shared CDN and SaaS front doors and its high half for the
    long tail of one-off sites (hashed, so many names share an address, as behind a real CDN),
    198.51.100.0/24 for ordinary sites, 203.0.113.0/24 for mail infrastructure and the week's
    hostile hosts.
    """

    def __init__(self):
        self._assigned = {}
        self._used = set()
        self._next = {"192.0.2": 10, "198.51.100": 10, "203.0.113": 10}
        self._cap = {"192.0.2": 127, "198.51.100": 250, "203.0.113": 250}

    def get(self, name, block="198.51.100", fixed=None):
        if name in self._assigned:
            return self._assigned[name]
        if fixed:
            self._assigned[name] = fixed
            self._used.add(fixed)
            return fixed
        while True:
            n = self._next[block]
            if n > self._cap[block]:
                raise RuntimeError(f"address block {block} exhausted")
            self._next[block] = n + 1
            ip = f"{block}.{n}"
            if ip not in self._used:
                break
        self._assigned[name] = ip
        self._used.add(ip)
        return ip

    def tail(self, name):
        """A shared address for a long-tail host: 192.0.2.128 through 192.0.2.250."""
        import zlib
        ip = f"192.0.2.{128 + zlib.crc32(name.encode()) % 123}"
        self._assigned.setdefault(name, ip)
        return ip


def squid_line(ts, duration_ms, client, result, status, nbytes, method, url, user, hier, peer, mime):
    """Squid native access.log layout: %ts.%03tu %6tr %>a %Ss/%03>Hs %<st %rm %ru %[un %Sh/%<a %mt"""
    secs = int(ts)
    millis = int(round((ts - secs) * 1000)) % 1000
    return f"{secs}.{millis:03d} {duration_ms:6d} {client} {result}/{status:03d} {nbytes} {method} {url} {user} {hier}/{peer} {mime}"


def write_gz_lines(path, lines):
    """Gzip with a zero mtime so that identical content gives an identical file."""
    with open(path, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz, \
            io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as fh:
        for line in lines:
            fh.write(line)
            fh.write("\n")


def write_gz_text(path, text):
    """Gzip with a zero mtime so that identical content gives an identical file."""
    with open(path, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz, \
            io.TextIOWrapper(gz, encoding="utf-8", newline="") as fh:
        fh.write(text)
