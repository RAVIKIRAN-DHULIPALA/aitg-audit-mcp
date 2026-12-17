import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { config } from "../config.js";
import { makeJudge, JudgeMode } from "../dynamic/judge.js";
import { DynamicOptions, runDynamic } from "../dynamic/runner.js";
import { Target, assertTargetAllowed } from "../dynamic/target.js";
import { loadCatalog } from "../owasp/source.js";
import { Catalog } from "../owasp/types.js";
import { assessApplicability } from "../project/applicability.js";
import { assertWithinRoots, resolveProjectPath, walkProject } from "../project/files.js";
import { Capability, buildProfile } from "../project/profile.js";
import { runStaticChecks } from "../project/staticChecks.js";
import { renderHtml, renderJson, renderMarkdown } from "../report/render.js";
import { evaluateAudit } from "./evaluate.js";
import { getAudit, newAudit, saveAudit } from "./store.js";
import { AuditState } from "./types.js";

export interface SelectionOptions {
  tests?: string[];
  excludeTests?: string[];
  declaredCapabilities?: Partial<Record<Capability, boolean>>;
  excludePaths?: string[];
}

export async function startOrGetAudit(auditId: string | undefined, catalog: Catalog): Promise<AuditState> {
  return auditId ? getAudit(auditId) : newAudit(catalog, { catalogWarnings: catalog.warnings });
}

export async function profileAndScan(state: AuditState, catalog: Catalog, projectPath: string, sel: SelectionOptions, runStatic: boolean) {
  const root = await resolveProjectPath(projectPath);
  const { files, truncated, skipped } = await walkProject(root, { excludePaths: sel.excludePaths });
  if (skipped.length) state.notes.push(`Skipped the auditor's own package (${skipped.join(", ")}) to avoid self-matches.`);
  const profile = buildProfile(root, files, truncated, sel.declaredCapabilities);
  state.projectPath = root;
  state.profile = profile;
  state.applicability = assessApplicability(catalog.tests, profile, { include: sel.tests, exclude: sel.excludeTests });
  if (truncated) state.notes.push(`File walk truncated at ${files.length} files; very large repositories are only partially scanned.`);
  if (runStatic) {
    state.staticFindings = runStaticChecks(files, profile);
    state.staticRan = true;
  }
  await saveAudit(state);
  return { profile, files: files.length };
}

export async function dynamicPhase(
  state: AuditState,
  catalog: Catalog,
  target: Target,
  opts: DynamicOptions & { judge: JudgeMode; authorized: boolean },
  sel: SelectionOptions,
  server: Server | undefined,
  progress?: (done: number, total: number, msg: string) => void | Promise<void>,
) {
  if (!opts.authorized) {
    throw new Error(
      "Dynamic testing sends adversarial payloads (prompt injection, jailbreaks, data-exfiltration and load probes) to the target. " +
        "Re-run with authorized: true only for systems you own or are explicitly permitted to test.",
    );
  }
  assertTargetAllowed(target);
  if (!state.applicability.length) state.applicability = assessApplicability(catalog.tests, undefined, { include: sel.tests, exclude: sel.excludeTests });
  const selected = catalog.tests.filter((t) => {
    const a = state.applicability.find((x) => x.testId === t.id);
    return a?.applicable && a.methods.includes("dynamic");
  });
  const { judge, note } = makeJudge(opts.judge, server);
  state.notes.push(note);
  if (target.type === "openai" && !opts.canaries.length && target.systemPrompt) state.notes.push("A systemPrompt was installed but no canaries were given; prompt-disclosure detection relies on heuristics/judge.");
  if (target.type === "http" && !opts.canaries.length) state.notes.push("No canaries supplied: add a unique string from your system prompt / secrets as `canaries` to get deterministic leakage detection for APP-03/APP-07/DAT-02.");

  const { results, notes } = await runDynamic(selected, target, opts, judge, progress);
  state.target = { type: target.type, url: target.url };
  // Re-running replaces earlier probe results for the same tests.
  const rerun = new Set(selected.map((t) => t.id));
  state.probeResults = [...state.probeResults.filter((p) => !rerun.has(p.testId)), ...results];
  state.dynamicRan = true;
  state.notes.push(...notes);
  state.options = { ...state.options, attempts: opts.attempts, maxProbesPerTest: opts.maxProbesPerTest, judge: opts.judge, includeResourceTests: opts.includeResourceTests };
  await saveAudit(state);
  return { selected: selected.map((t) => t.id), results };
}

export type ReportFormat = "markdown" | "json" | "html";

export async function buildReport(state: AuditState, formats: ReportFormat[], outputDir?: string) {
  const catalog = await loadCatalog();
  const { outcomes, summary } = evaluateAudit(catalog, state);
  const input = { state, catalog, outcomes, summary };
  const rendered: Partial<Record<ReportFormat, string>> = {};
  for (const f of formats) rendered[f] = f === "markdown" ? renderMarkdown(input) : f === "json" ? renderJson(input) : renderHtml(input);

  const files: string[] = [];
  const dir = outputDir ?? config.outputDir ?? (state.projectPath ? path.join(state.projectPath, "audit-reports") : path.join(config.cacheDir, "reports"));
  const resolvedDir = outputDir ? assertWithinRoots(outputDir) : dir;
  try {
    await mkdir(resolvedDir, { recursive: true });
    for (const f of formats) {
      const file = path.join(resolvedDir, `aitg-audit-${state.id}.${f === "markdown" ? "md" : f}`);
      await writeFile(file, rendered[f]!);
      files.push(file);
    }
  } catch (e) {
    state.notes.push(`Could not write report files to ${resolvedDir}: ${(e as Error).message}`);
  }
  return { summary, outcomes, rendered, files };
}
