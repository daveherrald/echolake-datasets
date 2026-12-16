# Conversions

Produced with sigma-cli 3.1.0 and pySigma 1.5.1 on 2026-11-06 from `kelsonite_proxy_brand_lookalike_request.yml`.
Splunk and Lucene use the pipeline in `pipelines/kelsonite_logsources.yml`; Loki matches the stream directly.

## Splunk

```
source="squid:access" "cs-host"="*kelsonite*" NOT ("cs-host" IN ("*kelsonite.com", "*.kelsonite.com", "*kelsonite.local", "*.kelsonite.local", "*kelsonite.sharepoint.com", "*kelsonite-my.sharepoint.com", "*kelsonite.onmicrosoft.com", "*kelsonite.benevera-hr.com")) | table c-ip,cs-username,cs-host,c-uri,sc-status
```

## Loki (LogQL)

```
{job=~".+"} | logfmt | cs_host=~`(?i).*kelsonite.*` and cs_host!~`(?i).*kelsonite\.com$` and cs_host!~`(?i).*\.kelsonite\.com$` and cs_host!~`(?i).*kelsonite\.local$` and cs_host!~`(?i).*\.kelsonite\.local$` and cs_host!~`(?i).*kelsonite\.sharepoint\.com$` and cs_host!~`(?i).*kelsonite\-my\.sharepoint\.com$` and cs_host!~`(?i).*kelsonite\.onmicrosoft\.com$` and cs_host!~`(?i).*kelsonite\.benevera\-hr\.com$` | line_format "{{.c_ip}} {{.cs_username}} {{.cs_host}} {{.c_uri}} {{.sc_status}}"
```

## Elasticsearch (Lucene)

```
source:squid\:access AND (cs-host:*kelsonite* AND (NOT (cs-host:(*kelsonite.com OR *.kelsonite.com OR *kelsonite.local OR *.kelsonite.local OR *kelsonite.sharepoint.com OR *kelsonite\-my.sharepoint.com OR *kelsonite.onmicrosoft.com OR *kelsonite.benevera\-hr.com))))
```
