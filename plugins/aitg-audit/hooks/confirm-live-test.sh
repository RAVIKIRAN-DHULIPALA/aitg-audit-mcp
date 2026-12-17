#!/bin/sh
# PreToolUse hook for aitg-audit (independent tool, not an official OWASP project).
#
# A live test sends prompt-injection, jailbreak and exfiltration payloads to
# another system. The server already requires authorized: true, but the model
# sets that field. This hook makes a person confirm in Claude Code's permission
# prompt whenever a call includes a target, even if the tool was auto-approved.
# Calls without a target (code-only audits) pass through untouched.
input=$(cat)

case "$input" in
  *'"target"'*) ;;
  *) exit 0 ;;
esac

url=$(printf '%s' "$input" | sed -n 's/.*"url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
url=$(printf '%s' "$url" | tr -d '"\\' | cut -c1-200)
[ -n "$url" ] || url="the configured target"

printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"aitg-audit is about to send prompt-injection, jailbreak and exfiltration test payloads to %s. Approve only if you own this system or have written permission to test it."}}\n' "$url"
