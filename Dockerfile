# Independent community tool - NOT an official OWASP project.
# Docker is the only supported way to self-host this MCP server.

# ---- build ---------------------------------------------------------------
# Runs on the builder's native platform: the output (dist/ and production
# node_modules) is plain JavaScript, so it is identical for amd64 and arm64.
# This keeps multi-arch builds from running npm and tsc under QEMU.
FROM --platform=$BUILDPLATFORM node:22-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev --ignore-scripts

# ---- runtime -------------------------------------------------------------
FROM node:22-alpine
LABEL org.opencontainers.image.title="aitg-audit-mcp" \
      org.opencontainers.image.description="Independent MCP server that audits LLM apps/AI agents using the public OWASP AI Testing Guide as a rule source. Not affiliated with or endorsed by the OWASP Foundation." \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/ravikiran-dhulipala/aitg-audit-mcp" \
      io.modelcontextprotocol.server.name="io.github.ravikiran-dhulipala/aitg-audit-mcp"

ENV NODE_ENV=production \
    AITG_AUDIT_IN_CONTAINER=1 \
    AITG_AUDIT_CACHE_DIR=/data \
    AUDIT_OUTPUT_DIR=/data/reports \
    AUDIT_ALLOWED_ROOTS=/workspace \
    MCP_HTTP_HOST=0.0.0.0 \
    MCP_HTTP_PORT=3333

WORKDIR /app
COPY --from=build /src/node_modules ./node_modules
COPY --from=build /src/dist ./dist
COPY package.json README.md NOTICE ./

# Non-root user; /workspace = projects to audit (mount read-only), /data = rule cache, audits, reports.
RUN mkdir -p /workspace /data/reports && chown -R node:node /data
USER node
VOLUME ["/data"]
EXPOSE 3333

# Default: stdio (docker run -i). For HTTP pass: --transport http  (see docker-compose.yml)
ENTRYPOINT ["node", "/app/dist/index.js"]
CMD ["--transport", "stdio"]
