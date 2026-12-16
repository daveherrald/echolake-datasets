# Detection rule

The one rule that opens this dataset's case, in Sigma, with a pySigma pipeline and conversions. A rule
firing is where the investigation starts, not where it ends.

| Rule | Detects | Log | Level | ATT&CK tags |
|---|---|---|---|---|
| `sigma/kelsonite_proxy_large_archive_download.yml` | A compressed archive of 20 MB or more fetched through the proxy | proxy | low | T1105 |

The ATT&CK tags on the rule name the hypothesis it screens for. This dataset's case does not
establish that the technique occurred; see the case disposition in `dataset.yaml`.

## Verification

| Check | Result |
|---|---|
| `sigma check` | clean (no rule, condition, or validation issues) |
| Matches in this dataset | 2 (ENG-WS04, the 47 MB download at 2026-10-20 15:02:05Z and the 21 MB resume at 16:05:27Z) |
| Matches in the other four Kelsonite datasets | 0 |
| Conversions | Splunk, Loki, and Lucene in `sigma/conversions.md` |

Matches were counted by applying the rule's logic directly to the gzipped files with a short Python
script equivalent to the detection block. For the proxy log, `cs-host` is the host part of the URL,
`c-uri` the URL, `c-uri-extension` the extension of the path, `sc-bytes` the byte column, and
`sc-status` the HTTP status after the slash. The message trace rules use the export's own column names.

## Toolchain

sigma-cli 3.1.0, pySigma 1.5.1, pysigma-backend-splunk 2.1.0, pysigma-backend-loki 0.15.1,
pysigma-backend-elasticsearch 2.1.1, run on 2026-11-06 with `uvx --from sigma-cli --with
pysigma-backend-splunk --with pysigma-backend-loki --with pysigma-backend-elasticsearch sigma`.

## Field names

Proxy rules use the Sigma proxy taxonomy (`cs-host`, `c-uri`, `c-uri-extension`, `cs-method`,
`sc-status`, `sc-bytes`, `c-ip`, `cs-username`); a Squid access log parsed into fields needs those
mapped from its positional columns. `sigma/pipelines/kelsonite_logsources.yml` adds a `source`
filter for each logsource; replace the names with your own index or sourcetype.
