# Conversions

Produced with sigma-cli 3.1.0 and pySigma 1.5.1 on 2026-11-06 from `kelsonite_proxy_large_archive_download.yml`.
Splunk and Lucene use the pipeline in `pipelines/kelsonite_logsources.yml`; Loki matches the stream directly.

## Splunk

```
source="squid:access" "cs-method"="GET" "c-uri-extension" IN ("zip", "7z", "rar") "sc-bytes">=20000000 | table c-ip,cs-username,cs-host,c-uri,sc-bytes,sc-status
```

## Loki (LogQL)

```
{job=~".+"} | logfmt | cs_method=~`(?i)^GET$` and (c_uri_extension=~`(?i)^zip$` or c_uri_extension=~`(?i)^7z$` or c_uri_extension=~`(?i)^rar$`) and sc_bytes>=20000000 | line_format "{{.c_ip}} {{.cs_username}} {{.cs_host}} {{.c_uri}} {{.sc_bytes}} {{.sc_status}}"
```

## Elasticsearch (Lucene)

```
source:squid\:access AND (cs-method:GET AND (c-uri-extension:(zip OR 7z OR rar)) AND sc-bytes:>=20000000)
```
