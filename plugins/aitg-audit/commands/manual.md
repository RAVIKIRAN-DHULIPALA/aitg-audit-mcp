---
description: Walk through the aitg-audit checks that need human evidence and record the answers.
argument-hint: "[auditId]"
disable-model-invocation: true
---

Complete the manual part of an audit: $ARGUMENTS

1. Call `audit_list_manual_checks` (most recent audit if none was given).
2. Go through the tests one at a time. For each, explain in plain words what to check and what counts as a pass, using the procedure the tool returns. Ask the user for the answer and any evidence.
3. Record each answer with `audit_record_manual_result` (PASS, FAIL, PARTIAL or NOT_APPLICABLE, with their notes). Never record a result the user did not give. Let them skip items.
4. When done or when the user stops, call `audit_generate_report` and summarise what changed.
