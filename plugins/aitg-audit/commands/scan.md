---
description: Code-only OWASP AI Testing Guide audit of this project, with a report. Sends nothing to any app.
argument-hint: "[tests, e.g. APP-01 INF]"
disable-model-invocation: true
---

Run a code-only AI security audit of the current project with the aitg-audit tools, following the `ai-security-audit` skill.

1. Call `audit_profile_project` and summarise the detected capabilities and applicable tests in a short list.
2. Call `audit_run` **without** a target. If the user gave test IDs or pillars here, pass them as `tests`: $ARGUMENTS
3. Present the result: overall risk, then each FAIL and WARN with file:line evidence and a one-line fix idea, then the count of tests needing manual review. Give the report file paths.
4. Offer next steps: `/aitg-audit:probe` for a live test, `/aitg-audit:manual` for the manual checklist, or fixing the findings.
