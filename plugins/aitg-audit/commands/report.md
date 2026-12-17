---
description: Re-generate and summarise the aitg-audit report (Markdown, JSON, HTML).
argument-hint: "[auditId]"
disable-model-invocation: true
---

Call `audit_generate_report` for this audit: $ARGUMENTS

If no audit ID was given, use the most recent one from `audit_list`. Then give:

1. The overall risk and the counts per verdict.
2. A table of FAIL and WARN items: test, severity, one-line reason.
3. What still needs manual review.
4. The paths of the Markdown, JSON and HTML files.

Add that this is an independent assessment based on the public OWASP AI Testing Guide, not an official OWASP assessment.
