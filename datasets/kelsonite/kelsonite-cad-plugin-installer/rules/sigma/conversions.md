# Conversions

Produced with sigma-cli 3.1.0 and pySigma 1.5.1 on 2026-11-06 from `kelsonite_proxy_installer_over_plain_http.yml`.
Splunk and Lucene use the pipeline in `pipelines/kelsonite_logsources.yml`; Loki matches the stream directly.

## Splunk

```
source="squid:access" "cs-method"="GET" "c-uri"="http://*" "c-uri-extension"="msi" "sc-status"=200 | table c-ip,cs-username,cs-host,c-uri,sc-bytes
```

## Loki (LogQL)

```
{job=~".+"} | logfmt | cs_method=~`(?i)^GET$` and c_uri=~`(?i)^http://.*` and c_uri_extension=~`(?i)^msi$` and sc_status=200 | line_format "{{.c_ip}} {{.cs_username}} {{.cs_host}} {{.c_uri}} {{.sc_bytes}}"
```

## Elasticsearch (Lucene)

```
source:squid\:access AND (cs-method:GET AND c-uri:http\:\/\/* AND c-uri-extension:msi AND sc-status:200)
```
