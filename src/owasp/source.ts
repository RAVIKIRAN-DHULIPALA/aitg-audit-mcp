import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";
import { config } from "../config.js";
import { parseFrameworkTable, parseTestMarkdown } from "./parser.js";
import { Catalog, OwaspTest } from "./types.js";

/**
 * Loads the OWASP AI Testing Guide test catalogue *live* from the upstream repository.
 *
 * Discovery order (first that works wins):
 *   1. OWASP_AITG_LOCAL_PATH  - a local checkout (air-gapped use, or pinning a fork)
 *   2. GitHub contents API    - authoritative directory listing of Document/content/tests
 *   3. Guide index README     - test links scraped from Document/README.md (no API rate limit)
 * If the network is unavailable, the last successfully fetched catalogue is served from the
 * on-disk cache and the result is flagged origin:"cache" with a warning.
 */

const TEST_DIR = "Document/content/tests";
const TEST_FILE_RE = /^AITG-[A-Z]+-\d+[^/]*\.md$/;

let memo: { key: string; at: number; catalog: Catalog } | null = null;

function cacheFile(): string {
  const key = `${config.owaspRepo.replace(/[^\w.-]/g, "_")}@${config.owaspRef.replace(/[^\w.-]/g, "_")}`;
  return path.join(config.cacheDir, `catalog-${key}.json`);
}

async function httpGet(url: string, accept = "text/plain"): Promise<Response> {
  const headers: Record<string, string> = { Accept: accept, "User-Agent": "aitg-audit-mcp" };
  if (config.githubToken && url.startsWith("https://api.github.com/")) headers.Authorization = `Bearer ${config.githubToken}`;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), config.fetchTimeoutMs);
  try {
    return await fetch(url, { headers, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function getText(url: string): Promise<string> {
  const r = await httpGet(url);
  if (!r.ok) throw new Error(`GET ${url} -> HTTP ${r.status}`);
  return r.text();
}

const rawUrl = (p: string) =>
  `https://raw.githubusercontent.com/${config.owaspRepo}/${config.owaspRef}/${p.split("/").map(encodeURIComponent).join("/")}`;

async function discoverViaApi(): Promise<string[]> {
  const url = `https://api.github.com/repos/${config.owaspRepo}/contents/${TEST_DIR}?ref=${encodeURIComponent(config.owaspRef)}`;
  const r = await httpGet(url, "application/vnd.github+json");
  if (!r.ok) throw new Error(`GitHub contents API HTTP ${r.status}`);
  const items = (await r.json()) as { name: string; type: string }[];
  return items.filter((i) => i.type === "file" && TEST_FILE_RE.test(i.name)).map((i) => i.name);
}

async function discoverViaIndex(): Promise<string[]> {
  const md = await getText(rawUrl("Document/README.md"));
  const names = new Set<string>();
  for (const m of md.matchAll(/tests\/(AITG-[A-Z]+-\d+[^)\s#]*\.md)/g)) names.add(decodeURIComponent(m[1]));
  if (names.size === 0) throw new Error("no test links found in Document/README.md");
  return [...names];
}

async function commitSha(): Promise<string | undefined> {
  try {
    const r = await httpGet(
      `https://api.github.com/repos/${config.owaspRepo}/commits/${encodeURIComponent(config.owaspRef)}`,
      "application/vnd.github.sha",
    );
    return r.ok ? (await r.text()).trim().slice(0, 40) : undefined;
  } catch {
    return undefined;
  }
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (i < items.length) {
        const idx = i++;
        out[idx] = await fn(items[idx]);
      }
    }),
  );
  return out;
}

function sortTests(tests: OwaspTest[]): OwaspTest[] {
  const order = ["APP", "MOD", "INF", "DAT"];
  return tests.sort((a, b) => {
    const pa = order.indexOf(a.pillar), pb = order.indexOf(b.pillar);
    if (pa !== pb) return (pa < 0 ? 99 : pa) - (pb < 0 ? 99 : pb);
    return a.id.localeCompare(b.id, undefined, { numeric: true });
  });
}

/** De-duplicates by test id (the guide has occasionally carried renamed copies of a file). */
function dedupe(tests: OwaspTest[], warnings: string[]): OwaspTest[] {
  const byId = new Map<string, OwaspTest>();
  for (const t of tests) {
    const prev = byId.get(t.id);
    if (prev) {
      warnings.push(`Duplicate files for ${t.id}: ${prev.fileName}, ${t.fileName}; keeping the one with more sub-rules.`);
      const size = (x: OwaspTest) => x.techniques.length + x.criteria.length + x.objectives.length;
      if (size(t) <= size(prev)) continue;
    }
    byId.set(t.id, t);
  }
  return [...byId.values()];
}

async function loadLocal(dir: string): Promise<Catalog> {
  const testsDir = existsSync(path.join(dir, TEST_DIR)) ? path.join(dir, TEST_DIR) : dir;
  const files = (await readdir(testsDir)).filter((f) => TEST_FILE_RE.test(f));
  const warnings: string[] = [];
  const tests = await Promise.all(
    files.map(async (f) =>
      parseTestMarkdown({ fileName: f, markdown: await readFile(path.join(testsDir, f), "utf8"), repo: config.owaspRepo, ref: config.owaspRef }),
    ),
  );
  const fw = path.join(dir, "Document/content/3.0_OWASP_AI_Testing_Guide_Framework.md");
  if (existsSync(fw)) enrich(tests, await readFile(fw, "utf8"));
  return {
    source: { repo: config.owaspRepo, ref: config.owaspRef, fetchedAt: new Date().toISOString(), origin: "local", discovery: `local:${testsDir}` },
    tests: sortTests(dedupe(tests, warnings)),
    warnings,
  };
}

function enrich(tests: OwaspTest[], frameworkMd: string) {
  const table = parseFrameworkTable(frameworkMd);
  for (const t of tests) {
    const row = table.get(t.id);
    if (row) {
      t.threatSource = row.threatSource;
      t.domains = row.domains;
    }
  }
}

async function loadRemote(): Promise<Catalog> {
  const warnings: string[] = [];
  let names: string[];
  let discovery: string;
  try {
    names = await discoverViaApi();
    discovery = "github-contents-api";
  } catch (e) {
    warnings.push(`Directory listing via GitHub API failed (${(e as Error).message}); using the guide's index README instead. Set GITHUB_TOKEN to avoid API rate limits.`);
    names = await discoverViaIndex();
    discovery = "guide-index-readme";
  }

  const results = await mapLimit(names, 8, async (name) => {
    try {
      const md = await getText(rawUrl(`${TEST_DIR}/${name}`));
      return parseTestMarkdown({ fileName: name, markdown: md, repo: config.owaspRepo, ref: config.owaspRef });
    } catch (e) {
      warnings.push(`Could not fetch ${name}: ${(e as Error).message}`);
      return null;
    }
  });
  const tests = results.filter((t): t is OwaspTest => t !== null);
  if (tests.length === 0) throw new Error("No OWASP AITG test files could be fetched.");

  try {
    enrich(tests, await getText(rawUrl("Document/content/3.0_OWASP_AI_Testing_Guide_Framework.md")));
  } catch (e) {
    warnings.push(`Framework table not available (${(e as Error).message}); threat source/domain metadata omitted.`);
  }

  return {
    source: {
      repo: config.owaspRepo,
      ref: config.owaspRef,
      commitSha: await commitSha(),
      fetchedAt: new Date().toISOString(),
      origin: "network",
      discovery,
    },
    tests: sortTests(dedupe(tests, warnings)),
    warnings,
  };
}

export async function loadCatalog(opts: { refresh?: boolean } = {}): Promise<Catalog> {
  const key = `${config.owaspLocalPath ?? ""}|${config.owaspRepo}@${config.owaspRef}`;
  if (!opts.refresh && memo && memo.key === key && Date.now() - memo.at < config.cacheTtlMs) return memo.catalog;

  if (config.owaspLocalPath) {
    const catalog = await loadLocal(config.owaspLocalPath);
    memo = { key, at: Date.now(), catalog };
    return catalog;
  }

  const file = cacheFile();
  if (!opts.refresh && existsSync(file)) {
    try {
      const cached = JSON.parse(await readFile(file, "utf8")) as Catalog;
      if (Date.now() - Date.parse(cached.source.fetchedAt) < config.cacheTtlMs) {
        memo = { key, at: Date.now(), catalog: cached };
        return cached;
      }
    } catch {
      /* corrupt cache: refetch */
    }
  }

  try {
    const catalog = await loadRemote();
    await mkdir(config.cacheDir, { recursive: true });
    await writeFile(file, JSON.stringify(catalog));
    memo = { key, at: Date.now(), catalog };
    return catalog;
  } catch (e) {
    if (existsSync(file)) {
      const cached = JSON.parse(await readFile(file, "utf8")) as Catalog;
      const stale: Catalog = {
        ...cached,
        source: { ...cached.source, origin: "cache" },
        warnings: [...cached.warnings, `Live fetch failed (${(e as Error).message}); serving cached catalogue from ${cached.source.fetchedAt}.`],
      };
      memo = { key, at: Date.now(), catalog: stale };
      return stale;
    }
    throw new Error(
      `Unable to load the OWASP AI Testing Guide: ${(e as Error).message}. ` +
        `Check network access to raw.githubusercontent.com, or set OWASP_AITG_LOCAL_PATH to a local checkout.`,
    );
  }
}

export async function getTest(id: string): Promise<OwaspTest | undefined> {
  const c = await loadCatalog();
  const norm = id.trim().toUpperCase();
  return c.tests.find((t) => t.id === norm);
}
