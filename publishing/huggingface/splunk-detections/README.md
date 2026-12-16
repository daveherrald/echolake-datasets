---
license: apache-2.0
pretty_name: EchoLake Splunk Security Content Attack Data
tags:
- cybersecurity
- security-telemetry
- echolake
---

# EchoLake Splunk Security Content Attack Data

Integrity-pinned sample attack data used by the EchoLake catalog of Splunk Security Content detection datasets.

This repository is the immutable payload distribution layer for the
[EchoLake dataset catalog](https://github.com/daveherrald/echolake-datasets).
The GitHub catalog carries manifests, provenance, documentation, and integrity
metadata. Files remain in their native formats so byte identity and parser
behavior are preserved.

## Release contents

- Dataset manifests: 1,866
- Manifest references: 1,934
- Unique payload files: 1,267
- Payload bytes: 7,622,472,161
- Integrity: `SHA256SUMS` and `release.json`
- License: apache-2.0

EchoLake manifests use full 40-character Hub commit URLs and verify every file
against its authored SHA-256. Human-readable tags identify releases, but replay
does not depend on a mutable branch or tag. The public payload is also mirrored
in a separate commit-addressed Amazon S3 prefix.
