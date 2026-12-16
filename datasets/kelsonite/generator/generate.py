#!/usr/bin/env python3
"""Build the Kelsonite dataset family.

Usage:
  python3 generate.py                                  # every dataset, into ../<dataset-name>/
  python3 generate.py --dataset kelsonite-enrollment-phish [--dataset ...]
  python3 generate.py --composite --out DIR            # the whole week with every case, for practice
  python3 generate.py --seed N

One organization, one working week of background, and five planted cases. Each dataset carries the
whole background plus exactly one case, so the only difference between two datasets is the case.
Output is deterministic for a given seed and generator version: the gzip members carry a zero
mtime, every planted block draws from its own random stream, and external addresses are assigned in
a fixed order, so a rebuild reproduces each file byte for byte. Python 3.10 or newer, standard
library only.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from kgen import org, osint  # noqa: E402
from kgen.mail import TRACE_COLUMNS, MailGen  # noqa: E402
from kgen.util import Rng, write_gz_lines, write_gz_text  # noqa: E402
from kgen.web import WebGen  # noqa: E402

GENERATOR_VERSION = "2.0.0"
DEFAULT_SEED = 20261022

# Dataset name -> the single case it carries. Case ids are the handles used in the generator.
DATASETS = {
    "kelsonite-enrollment-phish": "c1",
    "kelsonite-cad-plugin-installer": "c2",
    "kelsonite-drawing-package-download": "c3",
    "kelsonite-workbook-to-webmail": "c4",
    "kelsonite-remittance-change-invoice": "c5",
}
ALL_CASES = frozenset(DATASETS.values())


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_one(out, cases, seed, label):
    """Write data/, samples/mail/, environment/, osint/ (lookups and README), and build.json for one dataset."""
    for sub in ("data", "samples/mail", "environment", "osint"):
        os.makedirs(os.path.join(out, sub), exist_ok=True)

    # 1. web proxy
    web = WebGen(Rng(seed))
    lines = web.build(cases, seed)
    squid_path = os.path.join(out, "data", "squid_access.log.gz")
    write_gz_lines(squid_path, lines)

    # 2. mail trace and samples
    mail = MailGen(Rng(seed + 1))
    rows = mail.build(cases, seed)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=TRACE_COLUMNS, lineterminator="\n")
    w.writeheader()
    for row in rows:
        w.writerow(row)
    trace_path = os.path.join(out, "data", "o365_message_trace.csv.gz")
    write_gz_text(trace_path, buf.getvalue())
    for name in os.listdir(os.path.join(out, "samples", "mail")):
        if name.endswith(".eml") and name not in mail.samples:
            os.remove(os.path.join(out, "samples", "mail", name))
    for name, data in mail.samples.items():
        with open(os.path.join(out, "samples", "mail", name), "wb") as fh:
            fh.write(data)

    # 3. environment
    with open(os.path.join(out, "environment", "roster.csv"), "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["login", "display_name", "email", "department", "title", "workstation", "workstation_ip", "admin", "manager", "work_hours_local"])
        for u in org.USERS:
            w.writerow([u.login, u.display, u.email, u.dept, u.title, u.host, org.HOST_BY_NAME[u.host].ip, "yes" if u.admin else "no", u.manager, u.hours])
        for s in org.SERVICE_ACCOUNTS:
            w.writerow([s, s, "", "IT", "service account", "", "", "no", "t.okafor", ""])
    with open(os.path.join(out, "environment", "hosts.csv"), "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["hostname", "fqdn", "ip", "role", "department", "os", "owner"])
        for h in org.HOSTS:
            w.writerow([h.name, h.fqdn, h.ip, h.role, h.dept, h.os, h.owner])

    # 4. osint, scoped to the cases this dataset carries: the lookup file and the README that explains it
    with open(os.path.join(out, "osint", "lookups.json"), "w") as fh:
        json.dump(osint.build(cases), fh, indent=2)
        fh.write("\n")
    with open(os.path.join(out, "osint", "README.md"), "w") as fh:
        fh.write(osint.readme(cases))

    # 5. build record for the manifest and provenance
    summary = {
        "dataset": label,
        "cases": sorted(cases),
        "generator_version": GENERATOR_VERSION,
        "seed": seed,
        "files": {
            "data/squid_access.log.gz": {"event_count": len(lines), "sha256": sha256(squid_path), **web.stats()},
            "data/o365_message_trace.csv.gz": {"event_count": len(rows), "sha256": sha256(trace_path), **mail.stats()},
        },
        "samples": {f"samples/mail/{n}": {"bytes": len(d), "sha256": hashlib.sha256(d).hexdigest()} for n, d in mail.samples.items()},
        "external_addresses": dict(sorted(org.IPS._assigned.items())),
    }
    with open(os.path.join(out, "build.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    return summary


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", action="append", choices=sorted(DATASETS), help="build only this dataset (repeatable)")
    ap.add_argument("--composite", action="store_true", help="build the whole week with every case into --out")
    ap.add_argument("--out", help="output directory for --composite (required with it)")
    ap.add_argument("--root", default=os.path.join(HERE, ".."), help="parent directory of the dataset directories")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = ap.parse_args()

    if args.composite:
        if not args.out:
            ap.error("--composite needs --out")
        s = build_one(os.path.abspath(args.out), ALL_CASES, args.seed, "composite")
        print(f"composite: {s['files']['data/squid_access.log.gz']['event_count']} squid lines, "
              f"{s['files']['data/o365_message_trace.csv.gz']['event_count']} trace rows, {len(s['samples'])} samples")
        return

    for name in (args.dataset or sorted(DATASETS)):
        out = os.path.abspath(os.path.join(args.root, name))
        s = build_one(out, {DATASETS[name]}, args.seed, name)
        print(f"{name}: {s['files']['data/squid_access.log.gz']['event_count']} squid lines, "
              f"{s['files']['data/o365_message_trace.csv.gz']['event_count']} trace rows, {len(s['samples'])} samples")


if __name__ == "__main__":
    main()
