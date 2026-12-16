---
license: cc0-1.0
pretty_name: EchoLake Cloud Data Exfiltration
tags:
- cybersecurity
- security-telemetry
- echolake
---

# EchoLake Cloud Data Exfiltration

Native AWS, host, GitHub, and endpoint telemetry for a synthetic cloud credential-theft and data-exfiltration scenario.

This repository is the immutable payload distribution layer for
[EchoLake Cloud Data Exfiltration](https://github.com/daveherrald/echolake-datasets). The GitHub
catalog carries the authored manifests, provenance, environment documentation,
detection content, and replay instructions. The files here remain in their native
compressed formats so byte identity and parser behavior are preserved.

## Release contents

- Datasets: 1
- Payload files: 5
- Compressed bytes: 81,722,968
- Integrity: `SHA256SUMS` and `release.json`
- License: cc0-1.0

EchoLake manifests use full 40-character Hub commit URLs and verify every file
against its authored SHA-256. Human-readable tags identify releases, but replay
does not depend on a mutable branch or tag.

## Safety and provenance

The public payload is mirrored separately in Amazon S3. No customer data is
included. Consult the GitHub catalog for dataset-specific collection methods,
limitations, upstream attribution, and license details.
