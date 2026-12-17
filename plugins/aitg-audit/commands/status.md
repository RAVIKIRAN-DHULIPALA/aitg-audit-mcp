---
description: Show progress or results of a running or finished aitg-audit background job.
argument-hint: "[jobId or auditId]"
disable-model-invocation: true
---

Call `audit_status` for the job or audit the user named: $ARGUMENTS

If nothing was given, call `audit_list`, pick the most recent audit, and call `audit_status` with its `auditId`. Report the status and progress in one or two lines. If the job finished, summarise the verdicts (FAIL and WARN first) and give the report paths. If it failed, show the error and suggest a fix.
