---
description: Code-only OWASP AI Testing Guide audit of this project, with a report. Sends nothing to any app.
argument-hint: "[tests, e.g. APP-01 INF]"
disable-model-invocation: true
---

Run a code-only AI security audit of the current project with the aitg-audit tools, following the `ai-security-audit` skill.

1. Call `audit_profile_project` and summarise the detected capabilities and applicable tests in a short list.
2. Call `audit_run` **without** a target. If the user gave test IDs or pillars here, pass them as `tests`: $ARGUMENTS
3. **Review the pending sub-rules** as in `/aitg-audit:review` (record with `audit_record_subrule_results`, `assessor: "agent"`), then call `audit_generate_report`.
4. Present the result: overall risk, then each FAIL and WARN with file:line evidence and a one-line fix idea, then how many sub-rules you decided by review (not human-verified) and how many still need the user. Give the report file paths.
5. Offer next steps: `/aitg-audit:probe` for a live test, `/aitg-audit:manual` to answer what only they can, or fixing the findings.
