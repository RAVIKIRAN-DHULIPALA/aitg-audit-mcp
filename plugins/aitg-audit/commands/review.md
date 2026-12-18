---
description: Check the audit's pending OWASP sub-rules against the code, configs and transcripts, record each with evidence, and list what only a person can answer.
argument-hint: "[auditId] [tests, e.g. APP-07]"
disable-model-invocation: true
---

Review the pending sub-rules of an aitg-audit audit, following the "Reviewing sub-rules" section of the `ai-security-audit` skill. Arguments: $ARGUMENTS

1. Use the audit id from the arguments, or call `audit_list` and take the most recent audit. If there is none, run `/aitg-audit:scan` first.
2. Call `audit_list_manual_checks` (pass test IDs from the arguments as `testIds`).
3. For each test, read the code, prompts and configs each pending sub-rule needs. Record results in batches of up to 20 with `audit_record_subrule_results`, `assessor: "agent"`, each with a concrete `evidence` and a one-line `rationale`. Use `cannot_assess` when it depends on anything outside the repository.
4. Give a short progress line per test (for example "APP-07: 5 checked, 1 fail, 1 needs you").
5. List the `cannot_assess` items as plain-language questions for the user, grouped by test. Offer `/aitg-audit:manual` to answer them.
6. Call `audit_generate_report` and summarise: what changed, FAILs with file:line, and how many sub-rules are still waiting for a person.
