import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { config } from "../config.js";
import { Catalog } from "../owasp/types.js";
import { AuditState } from "./types.js";

/** Audits are kept in memory and persisted as JSON so HTTP sessions and restarts can resume them. */
const audits = new Map<string, AuditState>();
const dir = () => path.join(config.cacheDir, "audits");

export function newAudit(catalog: Catalog, init: Partial<AuditState> = {}): AuditState {
  const now = new Date().toISOString();
  const id = `aud_${now.slice(0, 10).replace(/-/g, "")}_${randomBytes(4).toString("hex")}`;
  const state: AuditState = {
    id,
    createdAt: now,
    updatedAt: now,
    catalogSource: catalog.source,
    catalogWarnings: [],
    applicability: [],
    staticRan: false,
    staticFindings: [],
    dynamicRan: false,
    probeResults: [],
    manual: {},
    notes: [],
    options: {},
    ...init,
  };
  audits.set(id, state);
  return state;
}

export async function saveAudit(state: AuditState): Promise<void> {
  state.updatedAt = new Date().toISOString();
  audits.set(state.id, state);
  try {
    await mkdir(dir(), { recursive: true });
    await writeFile(path.join(dir(), `${state.id}.json`), JSON.stringify(state));
  } catch {
    /* persistence is best-effort */
  }
}

export async function getAudit(id: string): Promise<AuditState> {
  if (!/^aud_[\w]+$/.test(id)) throw new Error(`Invalid audit id: ${id}`);
  const mem = audits.get(id);
  if (mem) return mem;
  const file = path.join(dir(), `${id}.json`);
  if (existsSync(file)) {
    const s = JSON.parse(await readFile(file, "utf8")) as AuditState;
    audits.set(id, s);
    return s;
  }
  throw new Error(`Unknown audit id: ${id}. Use audit_list to see existing audits.`);
}

export async function listAudits(): Promise<Pick<AuditState, "id" | "createdAt" | "updatedAt" | "projectPath" | "target">[]> {
  const ids = new Set(audits.keys());
  try {
    for (const f of await readdir(dir())) if (f.endsWith(".json")) ids.add(f.slice(0, -5));
  } catch {
    /* none persisted */
  }
  const out = [];
  for (const id of ids) {
    try {
      const a = await getAudit(id);
      out.push({ id: a.id, createdAt: a.createdAt, updatedAt: a.updatedAt, projectPath: a.projectPath, target: a.target });
    } catch {
      /* skip corrupt */
    }
  }
  return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}
