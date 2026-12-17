#!/bin/sh
# Starts the aitg-audit MCP server (stdio) in Docker.
# Independent community tool - NOT an official OWASP project.
#
# Claude Code exports CLAUDE_PROJECT_DIR to MCP servers; that project is the
# only host directory the container sees, and it is mounted read-only.
# CLAUDE_PLUGIN_OPTION_* hold the plugin's optional settings (see .mcp.json).
set -eu

IMAGE="ghcr.io/ravikiran-dhulipala/aitg-audit-mcp:0.1.6@sha256:0719e9c9edc349e33f703afbc190c91ee876359178db8058e3d4660278acf806"

exec docker run -i --rm --pull=missing \
  -v "$CLAUDE_PROJECT_DIR:/workspace:ro" \
  -v aitg-audit-data:/data \
  -e "AUDIT_PATH_MAP=$CLAUDE_PROJECT_DIR=/workspace" \
  -e CLAUDE_PLUGIN_OPTION_TARGET_API_KEY \
  -e CLAUDE_PLUGIN_OPTION_JUDGE_BASE_URL \
  -e CLAUDE_PLUGIN_OPTION_JUDGE_MODEL \
  -e CLAUDE_PLUGIN_OPTION_JUDGE_API_KEY \
  -e CLAUDE_PLUGIN_OPTION_GITHUB_TOKEN \
  --add-host=host.docker.internal:host-gateway \
  "$IMAGE"
