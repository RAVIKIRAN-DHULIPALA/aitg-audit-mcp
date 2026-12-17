# Privacy policy: aitg-audit-mcp

_Last updated: 2026-12-17_

aitg-audit-mcp is an independent community tool. It is **not** an official OWASP project and is not affiliated with or endorsed by the OWASP Foundation. It runs entirely on infrastructure you control (a Docker container you start). The author operates no server for it and receives no data from it.

## What it collects
Nothing is collected by the author. There is no telemetry, analytics, crash reporting or account.

## What it processes, and where data goes
| Data | Where it goes | When |
|---|---|---|
| Files of the project you mount at `/workspace` (read-only) | Stays in the container. Short code snippets appear in reports, with detected secrets redacted. | Profiling and static scan |
| Test prompts and the replies they get back | The target URL **you** configure | Only when you run a dynamic test with `authorized: true` |
| A test prompt and the target's reply | The judge **you** configure: your MCP client's own model (via MCP sampling) or the `AUDIT_JUDGE_*` endpoint | Only when a judge is enabled |
| Nothing of yours (download only) | `raw.githubusercontent.com` / `api.github.com`, to fetch the public OWASP AI Testing Guide | When rules are loaded or refreshed |

Credentials you provide (target API key, judge API key, GitHub token) are passed to the container as environment variables and sent only to the service they belong to. In the Claude Code plugin they are stored in Claude Code's credential store.

## Retention
Audits, reports and the rule cache are written to the `/data` Docker volume (`aitg-audit-data` by default) and kept until you delete them (`docker volume rm aitg-audit-data`). Third-party services you point the tool at (your target, your judge) apply their own retention policies.

## Your controls
Choose which directory to mount, whether to run dynamic tests, which hosts may receive traffic (`AUDIT_ALLOWED_TARGET_HOSTS`), and whether a judge is used. Remove all stored data by deleting the volume.

## Contact
Open an issue at https://github.com/ravikiran-dhulipala/aitg-audit-mcp/issues.
