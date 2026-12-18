---
description: Ask you the aitg-audit questions only a person can answer, and record your answers.
argument-hint: "[auditId]"
disable-model-invocation: true
---

Complete the manual part of an audit: $ARGUMENTS

1. Call `audit_list_manual_checks` (most recent audit if none was given).
2. If sub-rules are still pending that nobody has reviewed yet, check them first as in `/aitg-audit:review`, so the user is only asked what the code can't answer.
3. Go through the remaining items (pending, or reviewed as `cannot_assess`) one test at a time. Explain in plain words what to check and what counts as a pass. Ask the user for the answer and any evidence.
4. Record each answer per sub-rule with `audit_record_subrule_results`, `assessor: "human"` (pass, fail, partial or not_applicable, with their evidence and words). For a whole-test answer with no sub-rule detail, use `audit_record_manual_result`. Never record an answer the user did not give. Let them skip items.
5. When done or when the user stops, call `audit_generate_report` and summarise what changed.
