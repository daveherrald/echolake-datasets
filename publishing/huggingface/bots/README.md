---
license: cc0-1.0
pretty_name: EchoLake Boss of the SOC Telemetry
tags:
- cybersecurity
- security-telemetry
- echolake
---

# EchoLake Boss of the SOC Telemetry

Native multi-source security telemetry from Splunk Boss of the SOC, including original and documented time-shifted EchoLake releases.

## Source and attribution

Boss of the SOC datasets were created and published by Splunk under CC0-1.0.
The original projects are [botsv1](https://github.com/splunk/botsv1),
[botsv2](https://github.com/splunk/botsv2), and
[botsv3](https://github.com/splunk/botsv3). EchoLake adds replay manifests,
integrity metadata, and documented time-shifted variants.


This repository is the immutable payload distribution layer for the
[EchoLake dataset catalog](https://github.com/daveherrald/echolake-datasets).
The GitHub catalog carries manifests, provenance, documentation, and integrity
metadata. Files remain in their native formats so byte identity and parser
behavior are preserved.

## Release contents

- Dataset manifests: 8
- Manifest references: 668
- Unique payload files: 668
- Payload bytes: 16,083,355,069
- Integrity: `SHA256SUMS` and `release.json`
- License: cc0-1.0

EchoLake manifests use full 40-character Hub commit URLs and verify every file
against its authored SHA-256. Human-readable tags identify releases, but replay
does not depend on a mutable branch or tag. The public payload is also mirrored
in a separate commit-addressed Amazon S3 prefix.
