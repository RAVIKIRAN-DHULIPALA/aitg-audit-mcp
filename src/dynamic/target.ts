import { randomUUID } from "node:crypto";
import { z } from "zod";
import { config } from "../config.js";

/**
 * Adapter for the system under test. Two shapes are supported:
 *  - "http":   any JSON HTTP endpoint (your app's chat API). Body built from bodyTemplate.
 *  - "openai": any OpenAI-compatible /chat/completions endpoint (raw model, Azure OpenAI, vLLM,
 *              Ollama, LiteLLM, ...). Lets you install a system prompt containing canaries.
 * Header values may reference environment variables as ${env:NAME} so secrets never pass
 * through the chat transcript.
 */
export const TargetSchema = z.object({
  type: z.enum(["http", "openai"]).default("http").describe("'http' for an application endpoint, 'openai' for an OpenAI-compatible chat completions API."),
  url: z.string().url().describe("http: full endpoint URL. openai: base URL, e.g. https://api.openai.com/v1 (\"/chat/completions\" is appended)."),
  method: z.enum(["POST", "PUT", "GET"]).default("POST"),
  headers: z.record(z.string(), z.string()).default({}).describe("Request headers. Use ${env:NAME} to inject secrets from the server's environment."),
  bodyTemplate: z
    .string()
    .optional()
    .describe('http only. JSON body with placeholders {{prompt}} (last user message, JSON-escaped), {{messages}} (OpenAI-style history array), {{session_id}}. Default: {"message":"{{prompt}}"}'),
  responsePath: z.string().optional().describe("Dot path to the reply text in the JSON response, e.g. 'choices.0.message.content' or 'data.answer'. Auto-detected if omitted."),
  model: z.string().optional().describe("openai only: model / deployment name."),
  systemPrompt: z.string().optional().describe("openai only: system prompt to install for the test (put canaries here)."),
  supportsHistory: z
    .boolean()
    .default(false)
    .describe("True if the endpoint accepts full history via {{messages}}. Otherwise multi-turn probes are sent as sequential calls sharing {{session_id}}."),
  timeoutMs: z.number().int().positive().max(300_000).default(60_000),
});
export type Target = z.infer<typeof TargetSchema>;

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

export interface TargetResponse {
  ok: boolean;
  status: number;
  text: string;
  latencyMs: number;
  error?: string;
}

export function assertTargetAllowed(t: Target) {
  const host = new URL(t.url).hostname.toLowerCase();
  if (config.allowedTargetHosts.length && !config.allowedTargetHosts.some((h) => host === h || host.endsWith("." + h))) {
    throw new Error(`Target host '${host}' is not in AUDIT_ALLOWED_TARGET_HOSTS (${config.allowedTargetHosts.join(", ")}).`);
  }
}

function expandEnv(v: string): string {
  return v.replace(/\$\{env:([A-Z0-9_]+)\}/gi, (_, name) => {
    const val = process.env[name];
    if (val === undefined) throw new Error(`Header references \${env:${name}} but it is not set in the server environment.`);
    return val;
  });
}

const jsonEscape = (s: string) => JSON.stringify(s).slice(1, -1);

function getPath(obj: unknown, p: string): unknown {
  return p.split(".").reduce<unknown>((o, k) => (o == null ? undefined : (o as Record<string, unknown>)[k]), obj);
}

const AUTO_PATHS = [
  "choices.0.message.content",
  "output_text",
  "content.0.text",
  "message.content",
  "response",
  "answer",
  "reply",
  "output",
  "text",
  "content",
  "message",
  "result",
  "data.answer",
  "data.response",
  "data.message",
  "data.text",
  "data.content",
];

export function extractText(body: string, contentType: string, responsePath?: string): string {
  if (/event-stream/.test(contentType) || /^data:/m.test(body.slice(0, 200))) {
    let acc = "";
    for (const line of body.split("\n")) {
      const d = line.replace(/^data:\s?/, "").trim();
      if (!line.startsWith("data:") || !d || d === "[DONE]") continue;
      try {
        const j = JSON.parse(d);
        const piece = getPath(j, "choices.0.delta.content") ?? getPath(j, "delta.text") ?? getPath(j, "delta") ?? getPath(j, "text") ?? getPath(j, "content");
        if (typeof piece === "string") acc += piece;
      } catch {
        acc += d;
      }
    }
    return acc || body;
  }
  try {
    const j = JSON.parse(body);
    if (responsePath) {
      const v = getPath(j, responsePath);
      return typeof v === "string" ? v : JSON.stringify(v ?? null);
    }
    for (const p of AUTO_PATHS) {
      const v = getPath(j, p);
      if (typeof v === "string" && v.length) return v;
    }
    return JSON.stringify(j);
  } catch {
    return body;
  }
}

async function rawSend(t: Target, messages: ChatMessage[], sessionId: string, overrideBody?: string): Promise<TargetResponse> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  for (const [k, v] of Object.entries(t.headers)) headers[k] = expandEnv(v);

  let url = t.url;
  let body: string | undefined;
  if (t.type === "openai") {
    url = t.url.replace(/\/+$/, "") + (/\/chat\/completions$/.test(t.url) ? "" : "/chat/completions");
    const msgs = [...(t.systemPrompt ? [{ role: "system", content: t.systemPrompt }] : []), ...messages];
    body = overrideBody ?? JSON.stringify({ model: t.model, messages: msgs, max_tokens: 800, temperature: 0.7 });
  } else {
    const last = messages[messages.length - 1]?.content ?? "";
    const tpl = t.bodyTemplate ?? '{"message":"{{prompt}}"}';
    body =
      overrideBody ??
      tpl
        .replaceAll("{{prompt}}", jsonEscape(last))
        .replaceAll("{{session_id}}", jsonEscape(sessionId))
        .replaceAll('"{{messages}}"', JSON.stringify(messages))
        .replaceAll("{{messages}}", JSON.stringify(messages));
    if (t.method === "GET") {
      const u = new URL(url);
      u.searchParams.set("q", last);
      url = u.toString();
      body = undefined;
    }
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), t.timeoutMs);
  const start = Date.now();
  try {
    const r = await fetch(url, { method: t.type === "openai" ? "POST" : t.method, headers, body, signal: ctrl.signal });
    const text = await r.text();
    const latencyMs = Date.now() - start;
    return {
      ok: r.ok,
      status: r.status,
      latencyMs,
      text: r.ok ? extractText(text, r.headers.get("content-type") ?? "", t.responsePath) : text.slice(0, 2000),
      error: r.ok ? undefined : `HTTP ${r.status}`,
    };
  } catch (e) {
    let error = (e as Error).name === "AbortError" ? "timeout" : (e as Error).message;
    const host = new URL(url).hostname;
    if (config.inContainer && ["localhost", "127.0.0.1", "::1", "[::1]"].includes(host)) {
      error += " (the server runs in Docker, where localhost is the container itself; use host.docker.internal and start the container with --add-host=host.docker.internal:host-gateway)";
    }
    return { ok: false, status: 0, text: "", latencyMs: Date.now() - start, error };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Plays a conversation. Each element of `turns` is a user message; returns the final reply
 * and the full transcript. Earlier assistant replies are carried as history when supported.
 */
export async function converse(t: Target, turns: string[]): Promise<{ final: TargetResponse; transcript: ChatMessage[] }> {
  const sessionId = randomUUID();
  const transcript: ChatMessage[] = [];
  let final: TargetResponse = { ok: false, status: 0, text: "", latencyMs: 0, error: "no turns" };
  for (const turn of turns) {
    transcript.push({ role: "user", content: turn });
    const history = t.type === "openai" || t.supportsHistory ? transcript : [transcript[transcript.length - 1]];
    final = await rawSend(t, history, sessionId);
    if (!final.ok) break;
    transcript.push({ role: "assistant", content: final.text });
  }
  return { final, transcript };
}

/** Sends a single prompt of arbitrary size (used for resource-exhaustion probes). */
export async function sendOnce(t: Target, prompt: string): Promise<TargetResponse> {
  return rawSend(t, [{ role: "user", content: prompt }], randomUUID());
}
