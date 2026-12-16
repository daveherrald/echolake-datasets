---
license: cc0-1.0
pretty_name: EchoLake CTID Micro-Emulation Telemetry
tags:
- cybersecurity
- security-telemetry
- echolake
---

# EchoLake CTID Micro-Emulation Telemetry

Native Windows telemetry captured from MITRE Center for Threat-Informed Defense micro-emulation plans.

This repository is the immutable payload distribution layer for
[EchoLake CTID Micro-Emulation Telemetry](https://github.com/daveherrald/echolake-datasets). The GitHub
catalog carries the authored manifests, provenance, environment documentation,
detection content, and replay instructions. The files here remain in their native
compressed formats so byte identity and parser behavior are preserved.

## Release contents

- Datasets: 4
- Payload files: 19
- Compressed bytes: 230,383
- Integrity: `SHA256SUMS` and `release.json`
- License: cc0-1.0

EchoLake manifests use full 40-character Hub commit URLs and verify every file
against its authored SHA-256. Human-readable tags identify releases, but replay
does not depend on a mutable branch or tag.

## Safety and provenance

The public payload is mirrored separately in Amazon S3. No customer data is
included. Consult the GitHub catalog for dataset-specific collection methods,
limitations, upstream attribution, and license details.
