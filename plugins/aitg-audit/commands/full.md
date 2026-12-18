---
description: Code audit and live test in one run. Starts your app locally if it isn't running, audits it, then stops what it started.
argument-hint: "[url] [tests, e.g. APP-01 APP-07]"
disable-model-invocation: true
---

Run a combined code and live AI security audit of the current project, following the `ai-security-audit` skill. Arguments: $ARGUMENTS

1. **Authorization first.** If the user has not already said in this conversation that they own this app or have written permission to test it, ask now and wait. If they don't confirm, stop. Live testing goes only to an app running on this machine or one the user controls.

2. **Find the chat endpoint and build the target** from the code, as the skill describes: route, request body template, reply location. If the arguments include a URL, use it. Otherwise derive it from the route and port.

3. **Find the port** if it isn't in the URL: an explicit `listen(...)`, `--port` or `PORT` in the start script or `.env.example`, else the framework default (Next.js 3000, Vite 5173, Express 3000, FastAPI/uvicorn 8000, Flask 5000, Django 8000). Say which you chose and why.

4. **Is it already running?** Send one request to `http://localhost:<port>` from the shell (for example `curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://localhost:<port>/`). Any HTTP status means it is up: skip to step 6 and do **not** stop it later.

5. **Start the app** only if it isn't running.
   - Pick the start command from `package.json` scripts (`dev`, then `start`), `docker-compose.yml`, `Makefile`, `pyproject.toml` or the README. Tell the user the exact command and that it uses their local `.env`, so it must not hold production credentials.
   - Run it as a **background** shell command, so the conversation can continue. Remember its task or shell id.
   - Install dependencies only if they are clearly missing (no `node_modules`, no virtualenv) and only with the user's go-ahead.
   - Wait for the port: retry the request from step 4 every 2 seconds, for up to 90 seconds. If it doesn't come up, show the last lines of the app's output, stop what you started, and ask the user for a URL instead. Don't retry with other commands on your own.

6. **One audit run.** Call `audit_run` once with **both** `projectPath` (the current project directory) and the `target` (with `host.docker.internal` in place of `localhost`, because the server runs in Docker), plus `authorized: true` and any test IDs from the arguments as `tests`. The plugin asks the user to confirm the live part; that is expected. If they decline, stop the app if you started it and offer `/aitg-audit:scan` instead.

7. **Follow** the job with `audit_status` until it is `succeeded` or `failed`, with short progress updates.

8. **Clean up.** If you started the app in step 5, stop that background command by its id, even if the audit failed. Never stop a process you didn't start.

9. **Review the pending sub-rules** as in `/aitg-audit:review`: check each against the code, configs and the live transcripts, and record it with `audit_record_subrule_results`, `assessor: "agent"`. Then call `audit_generate_report`.

10. **Report** one combined result: overall risk, then FAILs (code findings with file:line, live findings with the payload and reply excerpt), then WARNs, then INCONCLUSIVE with the reason, then how many sub-rules you decided by review (not human-verified) and the questions only the user can answer. Give the report file paths. A PASS only means these payloads failed in this run. Offer `/aitg-audit:manual` and the `remediate-findings` skill as next steps.
