#!/usr/bin/env node
import { randomUUID, timingSafeEqual } from "node:crypto";
import { createServer as createHttpServer, IncomingMessage, ServerResponse } from "node:http";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { config, DISCLAIMER, setTransportMode, TransportMode } from "./config.js";
import { createServer, SERVER_NAME, SERVER_VERSION } from "./server.js";

function parseArgs(argv: string[]) {
  const out: { transport: TransportMode; port?: number; host?: string } = { transport: (process.env.MCP_TRANSPORT as TransportMode) || "stdio" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === "--transport" || a === "-t") out.transport = next() as TransportMode;
    else if (a.startsWith("--transport=")) out.transport = a.split("=")[1] as TransportMode;
    else if (a === "--http") out.transport = "http";
    else if (a === "--stdio") out.transport = "stdio";
    else if (a === "--port" || a === "-p") out.port = Number(next());
    else if (a.startsWith("--port=")) out.port = Number(a.split("=")[1]);
    else if (a === "--host") out.host = next();
    else if (a.startsWith("--host=")) out.host = a.split("=")[1];
    else if (a === "--help" || a === "-h") {
      process.stderr.write(
        `${SERVER_NAME} ${SERVER_VERSION}\n\n${DISCLAIMER}\n\nSupported deployment: the Docker image only (see README.md).\n` +
          `Usage (inside the container): [--transport stdio|http] [--port 3333] [--host 0.0.0.0]\n\n` +
          `HTTP endpoint: POST/GET/DELETE /mcp (Streamable HTTP), GET /health\nSee README.md for environment variables.\n`,
      );
      process.exit(0);
    }
  }
  if (out.transport !== "stdio" && out.transport !== "http") throw new Error(`Unknown transport '${out.transport}' (use stdio or http)`);
  return out;
}

// stdout belongs to the MCP protocol in stdio mode: route all logging to stderr.
const log = (...a: unknown[]) => process.stderr.write(`[${SERVER_NAME}] ${a.map(String).join(" ")}\n`);

async function startStdio() {
  setTransportMode("stdio");
  const server = createServer();
  await server.connect(new StdioServerTransport());
  log(`v${SERVER_VERSION} running on stdio`);
  if (process.stdin.isTTY) {
    log("Waiting for an MCP client on stdin. This is not an interactive shell: start it from an MCP client (Claude Code, Codex), or use --transport http.");
  }
  // Without `docker run -i` (or with -d, or Docker Desktop's Run button) stdin is closed
  // from the start and the server would exit 0 with no hint. Say why and fail instead.
  let received = false;
  process.stdin.once("data", () => (received = true));
  process.stdin.once("end", () => {
    if (received) return;
    log(
      "stdin closed before any MCP message arrived, so the server is exiting.\n" +
        "  This is a stdio MCP server: an MCP client must start it and keep stdin open.\n" +
        "  - Manual run: add -i         docker run -i --rm ghcr.io/ravikiran-dhulipala/aitg-audit-mcp:0.1\n" +
        "  - Don't use -d or Docker Desktop's Run button for stdio mode.\n" +
        "  - For a long-running container, use HTTP: --transport http with MCP_AUTH_TOKEN set (see docker-compose.yml).",
    );
    process.exit(1);
  });
}

function readJson(req: IncomingMessage, limit = 4 * 1024 * 1024): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > limit) {
        reject(Object.assign(new Error("Request body too large"), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve(undefined);
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("Invalid JSON"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function sendJsonRpcError(res: ServerResponse, status: number, message: string) {
  if (res.headersSent) return;
  res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message }, id: null }));
}

function authorized(req: IncomingMessage): boolean {
  if (!config.http.authToken) return true;
  const h = req.headers.authorization ?? "";
  const given = Buffer.from(h.replace(/^Bearer\s+/i, ""));
  const want = Buffer.from(config.http.authToken);
  return given.length === want.length && timingSafeEqual(given, want);
}

async function startHttp(host: string, port: number) {
  setTransportMode("http");
  const loopback = ["127.0.0.1", "localhost", "::1"].includes(host);
  if (!loopback && !config.http.authToken) {
    if (!config.http.allowUnauthenticated) {
      throw new Error(
        `Refusing to listen on ${host} without MCP_AUTH_TOKEN: anyone who can reach the port could read mounted projects and send attack traffic from this host. ` +
          "Set MCP_AUTH_TOKEN (recommended) or MCP_ALLOW_UNAUTHENTICATED=1.",
      );
    }
    log("WARNING: MCP_ALLOW_UNAUTHENTICATED=1 - HTTP endpoint has no authentication.");
  }
  const sessions = new Map<string, StreamableHTTPServerTransport>();

  const http = createHttpServer(async (req, res) => {
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    if (url.pathname === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ status: "ok", name: SERVER_NAME, version: SERVER_VERSION, sessions: sessions.size }));
      return;
    }
    if (url.pathname !== "/mcp") {
      res.writeHead(404).end("Not found");
      return;
    }
    if (!authorized(req)) {
      res.setHeader("WWW-Authenticate", "Bearer");
      return sendJsonRpcError(res, 401, "Unauthorized");
    }
    // DNS-rebinding / cross-site protection for browsers reaching a local server.
    const origin = req.headers.origin;
    if (origin && config.http.allowedOrigins.length && !config.http.allowedOrigins.includes(origin)) return sendJsonRpcError(res, 403, "Origin not allowed");
    if (origin && !config.http.allowedOrigins.length && loopback && !/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(origin)) return sendJsonRpcError(res, 403, "Origin not allowed");

    try {
      const sessionId = req.headers["mcp-session-id"] as string | undefined;
      if (req.method === "POST") {
        const body = await readJson(req);
        let transport = sessionId ? sessions.get(sessionId) : undefined;
        if (!transport) {
          if (sessionId) return sendJsonRpcError(res, 404, "Unknown or expired session");
          if (!isInitializeRequest(body)) return sendJsonRpcError(res, 400, "No session: first request must be initialize");
          transport = new StreamableHTTPServerTransport({
            sessionIdGenerator: () => randomUUID(),
            onsessioninitialized: (id) => {
              sessions.set(id, transport!);
            },
          });
          transport.onclose = () => {
            if (transport!.sessionId) sessions.delete(transport!.sessionId);
          };
          await createServer().connect(transport);
        }
        await transport.handleRequest(req, res, body);
        return;
      }
      if (req.method === "GET" || req.method === "DELETE") {
        const transport = sessionId ? sessions.get(sessionId) : undefined;
        if (!transport) return sendJsonRpcError(res, 404, "Unknown or expired session");
        await transport.handleRequest(req, res);
        return;
      }
      res.writeHead(405, { Allow: "GET, POST, DELETE" }).end();
    } catch (e) {
      log("request error:", (e as Error).message);
      sendJsonRpcError(res, (e as { status?: number }).status ?? 500, (e as Error).message);
    }
  });

  // Dynamic audits can run for many minutes.
  http.requestTimeout = 0;
  http.headersTimeout = 60_000;
  await new Promise<void>((resolve) => http.listen(port, host, resolve));
  log(`v${SERVER_VERSION} listening on http://${host}:${port}/mcp${config.http.authToken ? " (bearer auth on)" : ""}`);

  const shutdown = async () => {
    for (const t of sessions.values()) await t.close().catch(() => {});
    http.close(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

function assertSupportedRuntime() {
  if (config.inContainer || config.devMode) return;
  log(
    "This server is distributed for self-hosting as a Docker image only.\n" +
      "  docker run -i --rm ghcr.io/ravikiran-dhulipala/aitg-audit-mcp:0.1   # stdio\n" +
      "  docker compose up -d                                          # HTTP, from a clone of the repo\n" +
      "Contributors running from source can set AITG_AUDIT_DEV=1.",
  );
  process.exit(2);
}

/**
 * Claude Code PreToolUse hook for the plugin, run as `docker run -i ... <image> --hook confirm-live-test`.
 * Living in the image keeps the plugin free of shell scripts, so it works on Windows without `sh`.
 * A live test sends attack payloads to another system; when a call includes a target, ask a person
 * to confirm in the permission prompt, even if the tool was auto-approved. Code-only calls pass.
 * Writes only the hook JSON to stdout (no disclaimer), and fails closed: unparsable input that
 * mentions a target still asks.
 */
async function runHook(name: string | undefined): Promise<never> {
  if (name !== "confirm-live-test") {
    process.stderr.write(`Unknown hook '${name ?? ""}'. Available: confirm-live-test\n`);
    process.exit(1);
  }
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let target: unknown;
  try {
    target = (JSON.parse(raw) as { tool_input?: { target?: unknown } }).tool_input?.target;
  } catch {
    target = raw.includes('"target"') ? {} : undefined;
  }
  if (target === undefined || target === null) process.exit(0);
  const rawUrl = typeof target === "object" ? (target as { url?: unknown }).url : undefined;
  const url = typeof rawUrl === "string" && rawUrl.trim() ? rawUrl.replace(/[\u0000-\u001f"\\]/g, "").slice(0, 200) : "the configured target";
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "ask",
        permissionDecisionReason: `aitg-audit is about to send prompt-injection, jailbreak and exfiltration test payloads to ${url}. Approve only if you own this system or have written permission to test it.`,
      },
    }) + "\n",
  );
  process.exit(0);
}

async function main() {
  if (process.argv[2] === "--hook") return runHook(process.argv[3]);
  const args = parseArgs(process.argv.slice(2));
  assertSupportedRuntime();
  log(DISCLAIMER);
  if (args.transport === "http") await startHttp(args.host ?? config.http.host, args.port ?? config.http.port);
  else await startStdio();
}

main().catch((e) => {
  log("fatal:", process.env.DEBUG ? ((e as Error).stack ?? e) : ((e as Error).message ?? e));
  process.exit(1);
});
