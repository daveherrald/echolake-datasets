# Conversions

Produced with sigma-cli 3.1.0 and pySigma 1.5.1 on 2026-11-06 from `kelsonite_mail_outbound_large_message_to_webmail.yml`.
Splunk and Lucene use the pipeline in `pipelines/kelsonite_logsources.yml`; Loki matches the stream directly.

## Splunk

```
source="o365:reporting:messagetrace" SenderAddress="*@kelsonite.com" RecipientAddress IN ("*@gmail.com", "*@outlook.com", "*@hotmail.com", "*@yahoo.com", "*@icloud.com", "*@proton.me", "*@protonmail.com") Status="Delivered" Size>=200000 | table SenderAddress,RecipientAddress,Subject,Size,ToIP
```

## Loki (LogQL)

```
{job=~".+"} | logfmt | SenderAddress=~`(?i).*@kelsonite\.com$` and (RecipientAddress=~`(?i).*@gmail\.com$` or RecipientAddress=~`(?i).*@outlook\.com$` or RecipientAddress=~`(?i).*@hotmail\.com$` or RecipientAddress=~`(?i).*@yahoo\.com$` or RecipientAddress=~`(?i).*@icloud\.com$` or RecipientAddress=~`(?i).*@proton\.me$` or RecipientAddress=~`(?i).*@protonmail\.com$`) and Status=~`(?i)^Delivered$` and Size>=200000 | line_format "{{.SenderAddress}} {{.RecipientAddress}} {{.Subject}} {{.Size}} {{.ToIP}}"
```

## Elasticsearch (Lucene)

```
source:o365\:reporting\:messagetrace AND (SenderAddress:*@kelsonite.com AND (RecipientAddress:(*@gmail.com OR *@outlook.com OR *@hotmail.com OR *@yahoo.com OR *@icloud.com OR *@proton.me OR *@protonmail.com)) AND Status:Delivered AND Size:>=200000)
```
