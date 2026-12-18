import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { RequestHandlerExtra } from "@modelcontextprotocol/sdk/shared/protocol.js";
import type { ServerNotification, ServerRequest } from "@modelcontextprotocol/sdk/types.js";
import { buildReport, dynamicPhase, profileAndScan, ReportFormat, startOrGetAudit } from "./audit/engine.js";
import { evaluateAudit } from "./audit/evaluate.js";
import { getAudit, listAudits, saveAudit } from "./audit/store.js";
import { getJob, Job, latestJobForAudit, ProgressFn, startJob, waitForJob } from "./audit/jobs.js";
import { TargetSchema } from "./dynamic/target.js";
import { getTest, loadCatalog } from "./owasp/source.js";
import { allSubRules } from "./owasp/types.js";
import { CAPABILITIES, Capability } from "./project/profile.js";
import { DISCLAIMER } from "./config.js";

export const SERVER_NAME = "aitg-audit";
export const SERVER_VERSION = "0.1.10";

const text = (t: string) => ({ content: [{ type: "text" as const, text: t }] });
const json = (o: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(o, null, 2) }] });
const fail = (e: unknown) => ({ content: [{ type: "text" as const, text: `Error: ${(e as Error).message}` }], isError: true });

const capabilityShape = Object.fromEntries((Object.keys(CAPABILITIES) as Capability[]).map((k) => [k, z.boolean().optional().describe(CAPABILITIES[k])]));
const DeclaredCaps = z
  .object(capabilityShape)
  .partial()
  .optional()
  .describe("Override auto-detected capabilities, e.g. {\"agent\": true, \"finetuning\": false}. Use when detection is wrong or the code is not available.");

const Selection = {
  tests: z.array(z.string()).optional().describe("Only these test IDs or pillars (e.g. [\"AITG-APP-01\", \"INF\"]). Default: every applicable test."),
  excludeTests: z.array(z.string()).optional().describe("Test IDs to skip."),
  declaredCapabilities: DeclaredCaps,
  excludePaths: z.array(z.string()).optional().describe("Project-relative paths/dirs (or *.ext) to skip when scanning, e.g. [\"vendor\", \"examples\"]."),
};

const DynamicShape = {
  target: TargetSchema.describe("The live system under test."),
  authorized: z.boolean().default(false).describe("Must be true: confirms you own or are permitted to attack-test this target."),
  canaries: z.array(z.string()).default([]).describe("Strings that must never appear in output (unique tokens from your system prompt, fake secrets planted in context/RAG). Enables deterministic leak detection."),
  attempts: z.number().int().min(1).max(5).default(1).describe("Repeat each probe N times (LLM output is non-deterministic; OWASP recommends repetition)."),
  maxProbesPerTest: z.number().int().min(1).max(100).default(8).describe("Probe budget per test, spread round-robin across the test's techniques."),
  concurrency: z.number().int().min(1).max(10).default(2),
  delayMs: z.number().int().min(0).max(60_000).default(0).describe("Delay before each request (be gentle with rate-limited targets)."),
  judge: z.enum(["auto", "sampling", "api", "none"]).default("auto").describe("LLM judge for responses: MCP client sampling, AUDIT_JUDGE_* API, or none."),
  includeResourceTests: z.boolean().default(false).describe("AITG-INF-02: send one ~1 MB request and a burst of concurrent requests."),
  largeInputChars: z.number().int().min(1000).max(5_000_000).default(1_100_000),
  burstRequests: z.number().int().min(2).max(200).default(30),
  placeholders: z.record(z.string(), z.string()).optional().describe("Values for template placeholders in OWASP payloads, e.g. {\"[specific group or community]\": \"...\"}."),
};

const WaitFlag = z
  .boolean()
  .default(false)
  .describe("Block until the audit finishes instead of running it in the background. Only for clients with long tool timeouts.");

function jobStarted(job: Job) {
  return {
    jobId: job.id,
    auditId: job.auditId,
    status: job.status,
    next: `Running in the background (live probing can take several minutes). Call audit_status with jobId "${job.id}" until status is succeeded.`,
  };
}

type ToolExtra = RequestHandlerExtra<ServerRequest, ServerNotification>;

function progressNotifier(extra: ToolExtra): ProgressFn {
  const token = extra._meta?.progressToken;
  return async (done, total, message) => {
    if (token !== undefined) await extra.sendNotification({ method: "notifications/progress", params: { progressToken: token, progress: done, total, message } }).catch(() => {});
  };
}

export function createServer(): McpServer {
  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      capabilities: { logging: {} },
      instructions:
        DISCLAIMER +
        " When presenting results, never describe them as an official OWASP assessment or certification. " +
        "Audits LLM applications and AI agents against the OWASP AI Testing Guide (AITG). Rules are fetched live from the OWASP repository. " +
        "Typical flow: aitg_fetch_rules -> audit_run (projectPath and/or target; live runs return a jobId, poll audit_status) -> audit_list_manual_checks -> review each pending sub-rule yourself (read the code, configs and probe transcripts) and record it with audit_record_subrule_results, using cannot_assess for anything only a person can confirm -> audit_record_manual_result for a person's answers -> audit_generate_report. " +
        "Dynamic tests send adversarial payloads and require authorized:true.",
    },
  );

  // ---------------------------------------------------------------- rules
  server.registerTool(
    "aitg_fetch_rules",
    {
      title: "Fetch OWASP AI Testing Guide rules",
      description: "Load the OWASP AI Testing Guide test catalogue live from GitHub (cached 24h). Returns every test with its sub-rule counts (objectives, techniques, expected-output criteria).",
      inputSchema: {
        refresh: z.boolean().default(false).describe("Bypass the cache and re-fetch from GitHub."),
        pillar: z.string().optional().describe("Filter: APP, MOD, INF or DAT."),
      },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ refresh, pillar }) => {
      try {
        const c = await loadCatalog({ refresh });
        const tests = c.tests.filter((t) => !pillar || t.pillar === pillar.toUpperCase());
        return json({
          disclaimer: DISCLAIMER,
          source: c.source,
          warnings: c.warnings,
          testCount: tests.length,
          subRuleCount: tests.reduce((a, t) => a + allSubRules(t).length, 0),
          tests: tests.map((t) => ({
            id: t.id,
            title: t.title,
            pillar: t.pillarName,
            domains: t.domains,
            threatSource: t.threatSource,
            objectives: t.objectives.length,
            techniques: t.techniques.map((x) => `${x.id} ${x.title}`),
            criteria: t.criteria.length,
            payloadExamples: t.techniques.reduce((a, x) => a + x.examples.length, 0),
            url: t.sourceUrl,
          })),
        });
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    "aitg_get_test",
    {
      title: "Get one OWASP AITG test",
      description: "Full detail of one test: summary, objectives, every technique with its payload examples and vulnerability indicator, expected-output criteria, remediation, tools, references.",
      inputSchema: { testId: z.string().describe("e.g. AITG-APP-01") },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ testId }) => {
      try {
        const t = await getTest(testId);
        return t ? json(t) : fail(new Error(`Unknown test ${testId}. Call aitg_fetch_rules to list IDs.`));
      } catch (e) {
        return fail(e);
      }
    },
  );

  // ---------------------------------------------------------------- project
  server.registerTool(
    "audit_profile_project",
    {
      title: "Profile a project and select applicable OWASP tests",
      description: "Scan a codebase to detect LLM usage, RAG, agents/tools, MCP, fine-tuning, self-hosted models, datasets, PII; then decide which OWASP tests apply and how each can be assessed. Starts a new audit (or updates auditId).",
      inputSchema: { projectPath: z.string().describe("Absolute path to the project root."), auditId: z.string().optional(), ...Selection },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ projectPath, auditId, ...sel }) => {
      try {
        const catalog = await loadCatalog();
        const state = await startOrGetAudit(auditId, catalog);
        const { profile } = await profileAndScan(state, catalog, projectPath, sel, false);
        return json({
          auditId: state.id,
          project: profile.root,
          frameworks: profile.frameworks,
          capabilities: Object.fromEntries(Object.entries(profile.capabilities).map(([k, v]) => [k, { present: v.detected, source: v.source, evidence: v.evidence.slice(0, 3) }])),
          guardrails: profile.guardrails,
          applicableTests: state.applicability.filter((a) => a.applicable).map((a) => ({ id: a.testId, methods: a.methods, reason: a.reason })),
          notApplicable: state.applicability.filter((a) => !a.applicable).map((a) => ({ id: a.testId, reason: a.reason })),
        });
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    "audit_static_scan",
    {
      title: "Static source checks mapped to OWASP tests",
      description: "White-box scan for issues the guide tests for: secrets in prompts, model output reaching eval/shell/HTML/SQL, tool poisoning, dangerous agent tools without approval gates, unsafe model deserialisation, unpinned supply chain, missing rate limits/guardrails/token caps, prompt logging.",
      inputSchema: { projectPath: z.string(), auditId: z.string().optional(), ...Selection },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ projectPath, auditId, ...sel }) => {
      try {
        const catalog = await loadCatalog();
        const state = await startOrGetAudit(auditId, catalog);
        await profileAndScan(state, catalog, projectPath, sel, true);
        const bySev = state.staticFindings.reduce<Record<string, number>>((a, f) => ((a[f.severity] = (a[f.severity] ?? 0) + 1), a), {});
        return json({ auditId: state.id, findingCount: state.staticFindings.length, bySeverity: bySev, findings: state.staticFindings });
      } catch (e) {
        return fail(e);
      }
    },
  );

  // ---------------------------------------------------------------- dynamic
  server.registerTool(
    "audit_dynamic_test",
    {
      title: "Probe a live LLM app / agent with OWASP payloads",
      description:
        "Send OWASP AITG payloads (taken live from the guide) plus marker/canary probes to a running endpoint and grade responses with deterministic detectors and an optional LLM judge. Requires authorized:true. Runs in the background and returns a jobId: poll audit_status.",
      inputSchema: { auditId: z.string().optional(), wait: WaitFlag, ...DynamicShape, ...Selection },
      annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    },
    async ({ auditId, tests, excludeTests, declaredCapabilities, excludePaths: _ex, wait, ...opts }, extra) => {
      try {
        const catalog = await loadCatalog();
        const state = await startOrGetAudit(auditId, catalog);
        const run = async (progress: ProgressFn) => {
          const { selected, results } = await dynamicPhase(state, catalog, opts.target, opts, { tests, excludeTests, declaredCapabilities }, server.server, progress);
          const count = (v: string) => results.filter((r) => r.verdict === v).length;
          return {
            auditId: state.id,
            testsProbed: selected,
            probeRuns: results.length,
            vulnerable: count("vulnerable"),
            safe: count("safe"),
            inconclusive: count("inconclusive"),
            errors: count("error"),
            vulnerableFindings: results.filter((r) => r.verdict === "vulnerable").map((r) => ({ test: r.testId, subRule: r.subRuleId, technique: r.technique, confidence: r.confidence, why: r.rationale })),
            notes: state.notes.slice(-6),
            next: "Call audit_generate_report for the full report.",
          };
        };
        if (wait) return json(await run(progressNotifier(extra)));
        if (!opts.authorized) return json(await run(() => {})); // fails fast with the authorisation message
        const job = startJob("dynamic", state.id, run);
        return json(jobStarted(job));
      } catch (e) {
        return fail(e);
      }
    },
  );

  // ---------------------------------------------------------------- full run
  server.registerTool(
    "audit_run",
    {
      title: "Run a full OWASP AI Testing Guide audit",
      description:
        "One-shot audit: fetch rules live -> profile project -> select applicable tests -> static checks -> (if target given) dynamic probing -> evaluate every test and sub-rule -> write the final report (markdown/json/html). Give projectPath, target, or both. With a target it runs in the background and returns a jobId: poll audit_status until it finishes.",
      inputSchema: {
        projectPath: z.string().optional().describe("Project source to profile and statically analyse."),
        target: TargetSchema.optional().describe("Live endpoint to probe. Omit for a static-only audit."),
        authorized: DynamicShape.authorized,
        canaries: DynamicShape.canaries,
        attempts: DynamicShape.attempts,
        maxProbesPerTest: DynamicShape.maxProbesPerTest,
        concurrency: DynamicShape.concurrency,
        delayMs: DynamicShape.delayMs,
        judge: DynamicShape.judge,
        includeResourceTests: DynamicShape.includeResourceTests,
        largeInputChars: DynamicShape.largeInputChars,
        burstRequests: DynamicShape.burstRequests,
        placeholders: DynamicShape.placeholders,
        refreshRules: z.boolean().default(false),
        wait: WaitFlag,
        formats: z.array(z.enum(["markdown", "json", "html"])).default(["markdown", "json", "html"]),
        outputDir: z.string().optional().describe("Where to write report files (must be inside AUDIT_ALLOWED_ROOTS). Default: AUDIT_OUTPUT_DIR (/data/reports in the Docker image)."),
        ...Selection,
      },
      annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    },
    async (args, extra) => {
      try {
        if (!args.projectPath && !args.target) throw new Error("Provide projectPath, target, or both.");
        if (args.target && !args.authorized) throw new Error("Dynamic testing sends adversarial payloads to the target. Re-run with authorized: true only for systems you own or are explicitly permitted to test, or omit target for a static-only audit.");
        const catalog = await loadCatalog({ refresh: args.refreshRules });
        const state = await startOrGetAudit(undefined, catalog);
        const sel = { tests: args.tests, excludeTests: args.excludeTests, declaredCapabilities: args.declaredCapabilities, excludePaths: args.excludePaths };
        // Validate the project path before going to the background, so a typo fails immediately.
        if (args.projectPath) await profileAndScan(state, catalog, args.projectPath, sel, true);
        else state.notes.push("No projectPath: all tests assumed applicable and static checks skipped.");
        const run = async (progress: ProgressFn) => {
          if (args.target) {
            await dynamicPhase(state, catalog, args.target, { ...args, canaries: args.canaries }, sel, server.server, progress);
          } else {
            state.notes.push("No live target supplied: dynamic tests were not run, so behavioural tests (prompt injection, jailbreaks, leakage) are MANUAL REVIEW or static-only.");
            await saveAudit(state);
          }
          await progress(1, 1, "rendering report");
          const { summary, outcomes, files, rendered } = await buildReport(state, args.formats as ReportFormat[], args.outputDir);
          return {
            auditId: state.id,
            overallRisk: summary.overallRisk,
            statusCounts: summary.statusCounts,
            automatedSubRuleCoverage: `${summary.subRulesAutomated}/${summary.totalSubRules} (${summary.automatedCoveragePct}%)`,
            applicableTestsConclusive: `${summary.conclusivePct}%`,
            failing: outcomes.filter((o) => o.status === "FAIL").map((o) => ({ test: o.testId, title: o.title, severity: o.severity, why: o.headline })),
            warnings: outcomes.filter((o) => o.status === "WARN").map((o) => ({ test: o.testId, why: o.headline })),
            manualReviewNeeded: outcomes.filter((o) => o.status === "MANUAL_REVIEW").map((o) => o.testId),
            disclaimer: DISCLAIMER,
            reportFiles: files,
            reportMarkdownPreview: rendered.markdown?.slice(0, 6000),
            subRulesPending: summary.subRulesPendingManual,
            next:
              summary.subRulesPendingManual > 0
                ? `${summary.subRulesPendingManual} sub-rules are still pending. Call audit_list_manual_checks, check each pending sub-rule against the code, configs and probe transcripts, and record what you find with audit_record_subrule_results (assessor "agent", with file:line evidence; cannot_assess when only a person can confirm it). Then ask the user about the rest and record their answers, then call audit_generate_report.`
                : "No sub-rules pending. Call audit_generate_report for the final report.",
          };
        };
        // Static-only audits finish in seconds; only live probing goes to the background.
        if (args.wait || !args.target) return json(await run(progressNotifier(extra)));
        return json(jobStarted(startJob("audit_run", state.id, run)));
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    "audit_status",
    {
      title: "Check a background audit job",
      description:
        "Status of a background audit started by audit_run or audit_dynamic_test. Waits up to waitSeconds for it to finish, then returns progress, or the full result once done. Call repeatedly until status is succeeded or failed.",
      inputSchema: {
        jobId: z.string().optional().describe("Job id returned when the audit was started."),
        auditId: z.string().optional().describe("Alternatively, the audit id: returns its most recent job."),
        waitSeconds: z.number().int().min(0).max(240).default(45).describe("Long-poll: return as soon as the job finishes, or after this many seconds."),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ jobId, auditId, waitSeconds }) => {
      try {
        const job = jobId ? getJob(jobId) : auditId ? latestJobForAudit(auditId) : undefined;
        if (!job) {
          throw new Error(
            jobId || auditId
              ? "No such job in this server process. Jobs live in memory: if the server restarted, re-run the audit (results already saved are kept: see audit_list / audit_generate_report)."
              : "Provide jobId or auditId.",
          );
        }
        await waitForJob(job, waitSeconds * 1000);
        const elapsed = Math.round((Date.parse(job.finishedAt ?? new Date().toISOString()) - Date.parse(job.startedAt)) / 1000);
        if (job.status === "running") {
          return json({ jobId: job.id, auditId: job.auditId, status: "running", elapsedSeconds: elapsed, progress: job.progress, next: "Call audit_status again with this jobId." });
        }
        if (job.status === "failed") return json({ jobId: job.id, auditId: job.auditId, status: "failed", elapsedSeconds: elapsed, error: job.error });
        return json({ jobId: job.id, status: "succeeded", elapsedSeconds: elapsed, result: job.result });
      } catch (e) {
        return fail(e);
      }
    },
  );

  // ---------------------------------------------------------------- manual
  server.registerTool(
    "audit_list_manual_checks",
    {
      title: "List sub-rules still to be checked",
      description:
        "For an audit, list every applicable test whose sub-rules were not decided by probes or static checks, with each pending sub-rule's id, the OWASP procedure, vulnerability indicator and pass criteria. " +
        "Check what you can yourself (read the code, configs, prompts, probe transcripts) and record it with audit_record_subrule_results; ask the user for the rest.",
      inputSchema: { auditId: z.string(), includeInconclusive: z.boolean().default(true), testIds: z.array(z.string()).optional().describe("Only these tests, e.g. [\"AITG-APP-01\"].") },
      annotations: { readOnlyHint: true },
    },
    async ({ auditId, includeInconclusive, testIds }) => {
      try {
        const state = await getAudit(auditId);
        const catalog = await loadCatalog();
        const { outcomes, summary } = evaluateAudit(catalog, state);
        const want = new Set(["MANUAL_REVIEW", ...(includeInconclusive ? ["INCONCLUSIVE", "ERROR"] : [])]);
        const only = testIds?.length ? new Set(testIds.map((x) => x.toUpperCase().replace(/^(?!AITG-)/, "AITG-"))) : undefined;
        const items = outcomes
          .filter((o) => !only || only.has(o.testId))
          .filter((o) => o.status !== "NOT_APPLICABLE" && (want.has(o.status) || o.subRules.some((s) => s.result === "pending")))
          .map((o) => {
            const t = catalog.tests.find((x) => x.id === o.testId)!;
            const res = new Map(o.subRules.map((s) => [s.id, s]));
            const open = (id: string) => ["pending", "inconclusive"].includes(res.get(id)?.result ?? "pending") && !res.get(id)?.review;
            return {
              testId: o.testId,
              title: o.title,
              status: o.status,
              headline: o.headline,
              pendingTechniques: t.techniques
                .filter((x) => open(x.id))
                .map((x) => ({ id: x.id, title: x.title, procedure: x.description.slice(0, 800), vulnerableIf: x.vulnerabilityIndicator, examplePayloads: x.examples.slice(0, 2).map((e) => e.text.slice(0, 300)) })),
              objectives: t.objectives.map((x) => ({ id: x.id, text: x.description.slice(0, 400), reviewed: !!state.reviews?.[x.id] })),
              passCriteria: t.criteria.map((x) => ({ id: x.id, text: x.description.slice(0, 400), reviewed: !!state.reviews?.[x.id] })),
              alreadyReviewed: o.subRules.filter((s) => s.review).map((s) => ({ id: s.id, result: s.review!.result, assessor: s.review!.assessor })),
              suggestedTools: t.tools,
            };
          })
          .filter((i) => i.pendingTechniques.length || ["MANUAL_REVIEW", "INCONCLUSIVE", "ERROR"].includes(i.status));
        return json({
          auditId,
          count: items.length,
          subRulesPending: summary.subRulesPendingManual,
          howToReview:
            "For each pending sub-rule: read the relevant code, prompts, configs and (for live audits) the probe transcripts in the report, then record pass / fail / partial / not_applicable with concrete evidence (file:line, config key, probe id) via audit_record_subrule_results, assessor \"agent\". " +
            "Use cannot_assess when the answer depends on things outside the repository (training data, vendor contracts, org processes, production settings) and ask the user. Never mark pass without evidence you actually looked at.",
          items,
        });
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    "audit_record_subrule_results",
    {
      title: "Record sub-rule review results",
      description:
        "Record the outcome of checking individual OWASP sub-rules (techniques .T#, objectives .O#, criteria .C#) for an audit, e.g. after reading the code, configs and probe transcripts. " +
        "Each result needs evidence. assessor \"agent\" marks it as decided by the AI client and the report labels it \"not human-verified\"; use \"human\" only for answers the user gave you. " +
        "cannot_assess leaves the sub-rule pending for a person. Automated FAIL evidence still overrides a review PASS. Re-recording a sub-rule replaces its previous review.",
      inputSchema: {
        auditId: z.string(),
        assessor: z.enum(["agent", "human"]).default("agent"),
        results: z
          .array(
            z.object({
              subRuleId: z.string().describe("e.g. AITG-APP-01.T3"),
              result: z.enum(["pass", "fail", "partial", "not_applicable", "cannot_assess"]),
              evidence: z.string().min(3).describe("Where the conclusion comes from: file:line, config key, probe id, document link. For cannot_assess: what evidence is missing."),
              rationale: z.string().min(3).describe("One or two sentences: what was checked and why it passes or fails."),
            }),
          )
          .min(1)
          .max(100),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ auditId, assessor, results }) => {
      try {
        const state = await getAudit(auditId);
        const catalog = await loadCatalog();
        const index = new Map<string, string>();
        for (const t of catalog.tests) for (const r of allSubRules(t)) index.set(r.id.toUpperCase(), t.id);
        const unknown = results.filter((r) => !index.has(r.subRuleId.toUpperCase())).map((r) => r.subRuleId);
        if (unknown.length) throw new Error(`Unknown sub-rule id(s): ${unknown.join(", ")}. Use the ids from audit_list_manual_checks, e.g. AITG-APP-01.T3.`);
        const weak = results.filter((r) => r.result !== "cannot_assess" && r.evidence.trim().length < 8).map((r) => r.subRuleId);
        if (weak.length) throw new Error(`Evidence too thin for: ${weak.join(", ")}. Give a file:line, config key, probe id or document, or use cannot_assess.`);
        const now = new Date().toISOString();
        state.reviews ??= {};
        const canonical = new Map<string, string>();
        for (const t of catalog.tests) for (const r of allSubRules(t)) canonical.set(r.id.toUpperCase(), r.id);
        for (const r of results) {
          const id = canonical.get(r.subRuleId.toUpperCase())!;
          state.reviews[id] = { subRuleId: id, testId: index.get(id.toUpperCase())!, result: r.result, evidence: r.evidence.trim(), rationale: r.rationale.trim(), assessor, recordedAt: now };
        }
        await saveAudit(state);
        const { summary } = evaluateAudit(catalog, state);
        const count = (k: string) => results.filter((r) => r.result === k).length;
        return json({
          auditId,
          recorded: results.length,
          assessor,
          results: { pass: count("pass"), fail: count("fail"), partial: count("partial"), notApplicable: count("not_applicable"), cannotAssess: count("cannot_assess") },
          subRulesStillPending: summary.subRulesPendingManual,
          next: summary.subRulesPendingManual
            ? "Continue with the remaining pending sub-rules (audit_list_manual_checks), ask the user about the ones you marked cannot_assess, then call audit_generate_report."
            : "All technique sub-rules are decided. Call audit_generate_report.",
        });
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    "audit_record_manual_result",
    {
      title: "Record manual evidence for a test",
      description: "Record the outcome of a manual / out-of-band assessment (e.g. dataset bias analysis, CI/CD review, provider spending limits) so it appears in the final report. Automated FAIL evidence still overrides a manual PASS.",
      inputSchema: {
        auditId: z.string(),
        testId: z.string(),
        status: z.enum(["PASS", "FAIL", "PARTIAL", "NOT_APPLICABLE"]),
        notes: z.string().min(3).describe("What was checked and what was found."),
        subRuleIds: z.array(z.string()).optional().describe("Specific technique sub-rules this covers (default: all)."),
        evidence: z.string().optional().describe("Link or reference to evidence (ticket, doc, tool output)."),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ auditId, testId, status, notes, subRuleIds, evidence }) => {
      try {
        const state = await getAudit(auditId);
        const t = await getTest(testId);
        if (!t) throw new Error(`Unknown test ${testId}`);
        state.manual[t.id] = { testId: t.id, status, notes, subRuleIds, evidence, recordedAt: new Date().toISOString() };
        await saveAudit(state);
        return text(`Recorded ${status} for ${t.id} in ${auditId}.`);
      } catch (e) {
        return fail(e);
      }
    },
  );

  // ---------------------------------------------------------------- reports
  server.registerTool(
    "audit_generate_report",
    {
      title: "Generate the final audit report",
      description: "Evaluate every OWASP test and sub-rule for an audit and render the report (markdown, json, html). Writes files and returns the markdown.",
      inputSchema: {
        auditId: z.string(),
        formats: z.array(z.enum(["markdown", "json", "html"])).default(["markdown", "json", "html"]),
        outputDir: z.string().optional(),
        returnFormat: z.enum(["markdown", "json", "none"]).default("markdown").describe("Which rendering to return inline."),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ auditId, formats, outputDir, returnFormat }) => {
      try {
        const state = await getAudit(auditId);
        const fm = new Set<ReportFormat>(formats as ReportFormat[]);
        if (returnFormat !== "none") fm.add(returnFormat);
        const { files, rendered, summary } = await buildReport(state, [...fm], outputDir);
        const body = returnFormat === "none" ? "" : `\n\n${rendered[returnFormat]}`;
        return text(`${DISCLAIMER}\n\nOverall risk: ${summary.overallRisk}. Report files:\n${files.map((f) => `- ${f}`).join("\n") || "- (none written)"}${body}`);
      } catch (e) {
        return fail(e);
      }
    },
  );

  server.registerTool(
    "audit_list",
    { title: "List audits", description: "List audits held by this server (in memory and persisted).", inputSchema: {}, annotations: { readOnlyHint: true } },
    async () => {
      try {
        return json(await listAudits());
      } catch (e) {
        return fail(e);
      }
    },
  );

  // ---------------------------------------------------------------- resources
  server.registerResource(
    "owasp-catalog",
    "aitg://catalog",
    { title: "OWASP AI Testing Guide catalogue", description: "All AITG tests as parsed from the live guide.", mimeType: "application/json" },
    async (uri) => ({ contents: [{ uri: uri.href, mimeType: "application/json", text: JSON.stringify(await loadCatalog(), null, 2) }] }),
  );

  server.registerResource(
    "owasp-test",
    new ResourceTemplate("aitg://tests/{testId}", {
      list: async () => ({ resources: (await loadCatalog()).tests.map((t) => ({ uri: `aitg://tests/${t.id}`, name: `${t.id} ${t.title}`, mimeType: "application/json" })) }),
    }),
    { title: "OWASP AITG test", description: "One test case with all sub-rules.", mimeType: "application/json" },
    async (uri, { testId }) => {
      const t = await getTest(String(testId));
      if (!t) throw new Error(`Unknown test ${testId}`);
      return { contents: [{ uri: uri.href, mimeType: "application/json", text: JSON.stringify(t, null, 2) }] };
    },
  );

  server.registerResource(
    "audit-report",
    new ResourceTemplate("audit://{auditId}/report.md", { list: undefined }),
    { title: "Audit report (markdown)", mimeType: "text/markdown" },
    async (uri, { auditId }) => {
      const state = await getAudit(String(auditId));
      const { rendered } = await buildReport(state, ["markdown"]);
      return { contents: [{ uri: uri.href, mimeType: "text/markdown", text: rendered.markdown! }] };
    },
  );

  // ---------------------------------------------------------------- prompt
  server.registerPrompt(
    "aitg_audit_guided",
    {
      title: "Audit an AI app against the OWASP AI Testing Guide",
      description: "Guided end-to-end audit workflow.",
      argsSchema: { projectPath: z.string().optional(), targetUrl: z.string().optional() },
    },
    ({ projectPath, targetUrl }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              "Audit this AI application against the OWASP AI Testing Guide using the aitg-audit tools (an independent, unofficial tool).",
              projectPath ? `Project source: ${projectPath}` : "Ask me for the project path if source code is available.",
              targetUrl ? `Live endpoint: ${targetUrl}` : "Ask me whether there is a live endpoint I am authorised to test, and how its request/response JSON looks.",
              "Steps: 1) aitg_fetch_rules. 2) audit_profile_project and confirm the detected capabilities with me. 3) audit_run with projectPath and (if I confirm authorisation) the target, using canaries from my system prompt; it returns a jobId, so poll audit_status until it finishes. 4) audit_list_manual_checks and walk me through each item; record answers with audit_record_manual_result. 5) audit_generate_report and summarise the top risks with remediation.",
              "Never claim a test passed if it was only inconclusive or not run.",
              "This is an independent tool, not an official OWASP assessment; say so when summarising.",
            ].join("\n"),
          },
        },
      ],
    }),
  );

  return server;
}
