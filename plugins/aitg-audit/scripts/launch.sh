#!/bin/sh
# Starts the aitg-audit MCP server (stdio) in Docker.
# Independent community tool - NOT an official OWASP project.
#
# Claude Code exports CLAUDE_PROJECT_DIR to MCP servers; that project is the
# only host directory the container sees, and it is mounted read-only.
# CLAUDE_PLUGIN_OPTION_* hold the plugin's optional settings (see .mcp.json).
set -eu

IMAGE="ghcr.io/ravikiran-dhulipala/aitg-audit-mcp:0.1.4@sha256:042eb6c77dcc94c41f6458a3d298cb4937ad87c176b46660823d4f82ea40ca29"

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
