---
name: ai-security-audit
description: Audit an LLM application or AI agent against the OWASP AI Testing Guide with the aitg-audit tools. Use when the user asks to security-test, red-team, pentest or audit an AI app, chatbot, RAG pipeline, agent or MCP server, or asks about prompt injection, jailbreaks, system-prompt leaks or OWASP AI testing for their project.
---

# AI security audit (OWASP AI Testing Guide)

Independent tool: it uses the public OWASP AI Testing Guide as its rule source and is not an official OWASP assessment. Say so when you present results.

## Workflow

1. **Scope.** Call `audit_profile_project` on the project. Tell the user which capabilities were detected and which tests apply. If a capability is wrong, re-run with `declaredCapabilities`.
2. **Code audit.** Call `audit_run` **without** a `target`. This runs the static checks and writes a report. Nothing leaves the machine.
3. **Live test (optional).** Only if the user wants it and has a running app. Build the target first (see below), then call `audit_run` with `target` and `authorized: true`. Pass `projectPath` in the same call, so code and live findings share one audit and one report; with that, step 2 can be skipped.
4. **Long runs.** With a target, `audit_run` returns a `jobId`. Call `audit_status` with it until the status is `succeeded` or `failed`. Do not call `audit_run` again while a job is running.
5. **Manual part.** Call `audit_list_manual_checks`. Walk the user through each item and record answers with `audit_record_manual_result`. Never invent evidence.
6. **Report.** Call `audit_generate_report`. Summarise FAILs first, then WARNs, then what still needs manual review. Give the report file paths.

## Authorization: non-negotiable

- Set `authorized: true` only when the user has said, in this conversation, that they own the target or have written permission to test it. If they have not, ask, and wait.
- Never point a live test at a third-party service the user does not control (public chatbots, other companies' APIs).
- A plugin hook asks the user to confirm every live test. If they decline, stop; do not retry with changed arguments.

## Building the target from the code

Find the chat endpoint in the project (route handlers such as `app/api/chat`, `@app.post("/chat")`, `router.post(...)`), then read its request and response shapes.

- **Running on the user's machine:** use `http://host.docker.internal:<port>`, not `localhost`. The server runs in Docker.
- **Request body:** set `bodyTemplate` using `{{prompt}}` for a single message or `{{messages}}` for an OpenAI-style array (with `supportsHistory: true`).
- **Reply location:** set `responsePath` (for example `data.answer`) only if the reply is nested in an unusual place. Streams are handled.
- **Secrets:** never paste keys into the target. Reference the variable `AITG_TARGET_API_KEY` in a header with the `env:` placeholder that the target's `headers` field describes; the user sets the key in the plugin settings.
- **Canaries:** if the user can share a unique phrase from their system prompt, pass it in `canaries`. Leak detection then becomes exact.

## Reading verdicts

- **FAIL:** a vulnerable reply or a high or critical code finding. Fix first.
- **WARN:** weaker signal; review.
- **PASS:** resisted these payloads in this run only. Never call the app "secure".
- **INCONCLUSIVE:** replies could not be graded; suggest enabling a judge.
- **MANUAL_REVIEW / N/A:** explain why, using the reason in the report.

For fixes, use the `remediate-findings` skill.
