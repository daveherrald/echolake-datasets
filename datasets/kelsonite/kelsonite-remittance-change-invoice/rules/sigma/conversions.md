# Conversions

Produced with sigma-cli 3.1.0 and pySigma 1.5.1 on 2026-11-06 from `kelsonite_mail_inbound_remittance_change.yml`.
Splunk and Lucene use the pipeline in `pipelines/kelsonite_logsources.yml`; Loki matches the stream directly.

## Splunk

```
source="o365:reporting:messagetrace" Status="Delivered" Subject="*invoice*" Subject IN ("*remittance*", "*bank detail*", "*banking detail*", "*payment detail*", "*new account*", "*updated account*") NOT SenderAddress="*@kelsonite.com" | table SenderAddress,RecipientAddress,Subject,FromIP,MessageId
```

## Loki (LogQL)

```
{job=~".+"} | logfmt | Status=~`(?i)^Delivered$` and Subject=~`(?i).*invoice.*` and (Subject=~`(?i).*remittance.*` or Subject=~`(?i).*bank\ detail.*` or Subject=~`(?i).*banking\ detail.*` or Subject=~`(?i).*payment\ detail.*` or Subject=~`(?i).*new\ account.*` or Subject=~`(?i).*updated\ account.*`) and SenderAddress!~`(?i).*@kelsonite\.com$` | line_format "{{.SenderAddress}} {{.RecipientAddress}} {{.Subject}} {{.FromIP}} {{.MessageId}}"
```

## Elasticsearch (Lucene)

```
source:o365\:reporting\:messagetrace AND ((Status:Delivered AND Subject:*invoice*) AND (Subject:(*remittance* OR *bank\ detail* OR *banking\ detail* OR *payment\ detail* OR *new\ account* OR *updated\ account*)) AND (NOT SenderAddress:*@kelsonite.com))
```
