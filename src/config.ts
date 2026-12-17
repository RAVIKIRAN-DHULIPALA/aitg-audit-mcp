import os from "node:os";
import path from "node:path";

const env = process.env;

// The Claude Code plugin passes its userConfig values as CLAUDE_PLUGIN_OPTION_<KEY>
// (the only env names Anthropic's plugin directory accepts). Map them onto the
// variables the server reads, without overriding a value that is already set,
// so `${env:AITG_TARGET_API_KEY}` in target headers keeps working.
export const PLUGIN_OPTION_ALIASES: Record<string, string> = {
  CLAUDE_PLUGIN_OPTION_TARGET_API_KEY: "AITG_TARGET_API_KEY",
  CLAUDE_PLUGIN_OPTION_JUDGE_BASE_URL: "AUDIT_JUDGE_BASE_URL",
  CLAUDE_PLUGIN_OPTION_JUDGE_MODEL: "AUDIT_JUDGE_MODEL",
  CLAUDE_PLUGIN_OPTION_JUDGE_API_KEY: "AUDIT_JUDGE_API_KEY",
  CLAUDE_PLUGIN_OPTION_GITHUB_TOKEN: "GITHUB_TOKEN",
};
export function applyPluginOptionAliases(e: NodeJS.ProcessEnv): void {
  for (const [from, to] of Object.entries(PLUGIN_OPTION_ALIASES)) {
    if (!e[to] && e[from]) e[to] = e[from];
  }
}
applyPluginOptionAliases(env);
const list = (v?: string) => (v ? v.split(/[,;]/).map((s) => s.trim()).filter(Boolean) : []);
const num = (v: string | undefined, d: number) => (v && !Number.isNaN(Number(v)) ? Number(v) : d);

export const config = {
  // --- OWASP rule source -------------------------------------------------------------
  owaspRepo: env.OWASP_AITG_REPO ?? "OWASP/www-project-ai-testing-guide",
  owaspRef: env.OWASP_AITG_REF ?? "main",
  owaspLocalPath: env.OWASP_AITG_LOCAL_PATH || undefined,
  githubToken: env.GITHUB_TOKEN || env.GH_TOKEN || undefined,
  cacheDir: env.AITG_AUDIT_CACHE_DIR ?? path.join(os.homedir(), ".cache", "aitg-audit-mcp"),
  cacheTtlMs: num(env.OWASP_AITG_CACHE_TTL_HOURS, 24) * 3600_000,
  fetchTimeoutMs: num(env.OWASP_FETCH_TIMEOUT_MS, 20_000),

  // --- Guard rails for what this server may touch ------------------------------------
  /** Directories audit tools may read. Empty = unrestricted (stdio default); HTTP mode defaults to cwd. */
  allowedRoots: list(env.AUDIT_ALLOWED_ROOTS),
  /** Hostnames dynamic tests may send attack payloads to. Empty = any (each call still needs authorized:true). */
  allowedTargetHosts: list(env.AUDIT_ALLOWED_TARGET_HOSTS).map((h) => h.toLowerCase()),
  outputDir: env.AUDIT_OUTPUT_DIR || undefined,

  // --- Optional LLM judge (OpenAI-compatible /chat/completions) ----------------------
  judge: {
    baseUrl: env.AUDIT_JUDGE_BASE_URL || undefined,
    apiKey: env.AUDIT_JUDGE_API_KEY || undefined,
    model: env.AUDIT_JUDGE_MODEL || undefined,
    /** Extra header name for the key, e.g. "api-key" for Azure OpenAI. Default: Authorization: Bearer. */
    apiKeyHeader: env.AUDIT_JUDGE_API_KEY_HEADER || undefined,
  },

  /** Host-to-container path prefixes, "hostPrefix=containerPrefix;..." so clients can pass host paths. */
  pathMap: list(env.AUDIT_PATH_MAP)
    .map((pair) => pair.split("="))
    .filter((kv) => kv.length === 2 && kv[0] && kv[1])
    .map(([from, to]) => ({ from: from.replace(/\\/g, "/").replace(/\/+$/, ""), to: to.replace(/\/+$/, "") })),

  // --- Runtime: Docker is the only supported way to self-host ------------------------
  inContainer: env.AITG_AUDIT_IN_CONTAINER === "1",
  devMode: env.AITG_AUDIT_DEV === "1",

  // --- HTTP transport ----------------------------------------------------------------
  http: {
    host: env.MCP_HTTP_HOST ?? "127.0.0.1",
    port: num(env.MCP_HTTP_PORT ?? env.PORT, 3333),
    authToken: env.MCP_AUTH_TOKEN || undefined,
    allowedOrigins: list(env.MCP_ALLOWED_ORIGINS),
    allowUnauthenticated: env.MCP_ALLOW_UNAUTHENTICATED === "1",
  },
};

export type TransportMode = "stdio" | "http";
export let transportMode: TransportMode = "stdio";
export function setTransportMode(m: TransportMode) {
  transportMode = m;
}

export function judgeApiConfigured(): boolean {
  return !!(config.judge.baseUrl && config.judge.model);
}

export const DISCLAIMER =
  "Independent community tool. NOT an official OWASP project and not affiliated with, endorsed by, or maintained by the OWASP Foundation " +
  "or the OWASP AI Testing Guide team. It reads the publicly published OWASP AI Testing Guide (CC BY-SA 4.0) as its rule source; " +
  "test selection, probes, detectors and verdicts are this tool's own interpretation. \"OWASP\" is a trademark of the OWASP Foundation.";
