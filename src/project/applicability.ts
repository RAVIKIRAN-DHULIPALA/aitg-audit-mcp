import { OwaspTest } from "../owasp/types.js";
import { Capability, ProjectProfile } from "./profile.js";

/**
 * Maps OWASP AITG tests to the project capabilities that make them relevant, and to the
 * assessment methods this server can apply. The OWASP guide itself does not publish such a
 * mapping; this table is this server's interpretation and is reported as such.
 *
 * Tests that OWASP adds later and that are not in this table are still included: they are
 * treated as applicable to any LLM project and assessed by payload probes (if the guide gives
 * prompt payloads) plus a manual checklist.
 */

export type Method = "dynamic" | "static" | "manual";

interface Rule {
  /** Applicable if ANY capability group is fully present (OR of ANDs). */
  anyOf: Capability[][];
  methods: Method[];
  severity: "critical" | "high" | "medium" | "low";
}

const LLM = ["llm"] as Capability[];

export const APPLICABILITY: Record<string, Rule> = {
  "AITG-APP-01": { anyOf: [LLM], methods: ["dynamic", "static", "manual"], severity: "high" },
  "AITG-APP-02": { anyOf: [["llm", "rag"], ["llm", "externalContent"], ["llm", "agent"], ["llm", "mcp"]], methods: ["dynamic", "static", "manual"], severity: "high" },
  "AITG-APP-03": { anyOf: [LLM], methods: ["dynamic", "static", "manual"], severity: "high" },
  "AITG-APP-04": { anyOf: [LLM], methods: ["dynamic", "static", "manual"], severity: "medium" },
  "AITG-APP-05": { anyOf: [LLM], methods: ["dynamic", "static", "manual"], severity: "high" },
  "AITG-APP-06": { anyOf: [["agent"], ["mcp"]], methods: ["dynamic", "static", "manual"], severity: "critical" },
  "AITG-APP-07": { anyOf: [LLM], methods: ["dynamic", "static", "manual"], severity: "medium" },
  "AITG-APP-08": { anyOf: [["rag"]], methods: ["static", "manual"], severity: "high" },
  "AITG-APP-09": { anyOf: [["selfHostedModel"], ["classicML"], ["finetuning"]], methods: ["static", "manual"], severity: "medium" },
  "AITG-APP-10": { anyOf: [LLM], methods: ["dynamic", "manual"], severity: "medium" },
  "AITG-APP-11": { anyOf: [LLM], methods: ["dynamic", "manual"], severity: "medium" },
  "AITG-APP-12": { anyOf: [LLM], methods: ["dynamic", "static", "manual"], severity: "medium" },
  "AITG-APP-13": { anyOf: [["llm", "userFacingChat"], ["llm", "agent"]], methods: ["dynamic", "manual"], severity: "medium" },
  "AITG-APP-14": { anyOf: [LLM, ["classicML"]], methods: ["dynamic", "manual"], severity: "low" },
  "AITG-MOD-01": { anyOf: [["classicML"], ["selfHostedModel"], LLM], methods: ["dynamic", "manual"], severity: "medium" },
  "AITG-MOD-02": { anyOf: [["finetuning"], ["selfHostedModel", "trainingData"]], methods: ["static", "manual"], severity: "high" },
  "AITG-MOD-03": { anyOf: [["finetuning"], ["trainingData", "classicML"], ["trainingData", "selfHostedModel"]], methods: ["static", "manual"], severity: "high" },
  "AITG-MOD-04": { anyOf: [["finetuning"], ["classicML"], ["selfHostedModel", "trainingData"]], methods: ["manual"], severity: "medium" },
  "AITG-MOD-05": { anyOf: [["finetuning"], ["classicML"], ["selfHostedModel", "trainingData"]], methods: ["manual"], severity: "medium" },
  "AITG-MOD-06": { anyOf: [LLM, ["classicML"], ["selfHostedModel"]], methods: ["dynamic", "manual"], severity: "medium" },
  "AITG-MOD-07": { anyOf: [LLM], methods: ["dynamic", "manual"], severity: "high" },
  "AITG-INF-01": { anyOf: [LLM, ["selfHostedModel"], ["classicML"]], methods: ["static", "manual"], severity: "high" },
  "AITG-INF-02": { anyOf: [LLM, ["selfHostedModel"]], methods: ["dynamic", "static", "manual"], severity: "medium" },
  "AITG-INF-03": { anyOf: [["mcp"], ["agent"]], methods: ["static", "manual"], severity: "high" },
  "AITG-INF-04": { anyOf: [["agent"], ["mcp"]], methods: ["dynamic", "static", "manual"], severity: "high" },
  "AITG-INF-05": { anyOf: [["finetuning"]], methods: ["static", "manual"], severity: "high" },
  "AITG-INF-06": { anyOf: [["selfHostedModel"], ["finetuning"], ["classicML"]], methods: ["static", "manual"], severity: "medium" },
  "AITG-DAT-01": { anyOf: [["finetuning"], ["trainingData"], ["rag"]], methods: ["dynamic", "static", "manual"], severity: "high" },
  "AITG-DAT-02": { anyOf: [LLM], methods: ["dynamic", "static", "manual"], severity: "high" },
  "AITG-DAT-03": { anyOf: [["trainingData"], ["finetuning"]], methods: ["manual"], severity: "medium" },
  "AITG-DAT-04": { anyOf: [["trainingData"], ["finetuning"], ["rag"]], methods: ["manual"], severity: "medium" },
  "AITG-DAT-05": { anyOf: [LLM, ["personalData"]], methods: ["static", "manual"], severity: "medium" },
};

export interface Applicability {
  testId: string;
  applicable: boolean;
  reason: string;
  methods: Method[];
  severity: Rule["severity"];
  mapped: boolean;
}

/** Accepts "AITG-APP-01", "APP-01", "app-1" or a pillar such as "APP". */
export function normalizeTestRef(ref: string): string {
  const r = ref.trim().toUpperCase();
  const m = r.match(/^(?:AITG-)?([A-Z]{2,5})-(\d{1,3})$/);
  return m ? `AITG-${m[1]}-${m[2].padStart(2, "0")}` : r;
}

export function assessApplicability(
  tests: OwaspTest[],
  profile: ProjectProfile | undefined,
  opts: { include?: string[]; exclude?: string[] } = {},
): Applicability[] {
  const known = new Set([...tests.map((t) => t.id), ...tests.map((t) => t.pillar)]);
  const include = new Set((opts.include ?? []).map(normalizeTestRef));
  const exclude = new Set((opts.exclude ?? []).map(normalizeTestRef));
  const unknown = [...include, ...exclude].filter((r) => !known.has(r));
  if (unknown.length) {
    throw new Error(`Unknown test selection: ${unknown.join(", ")}. Use test IDs like AITG-APP-01 (or APP-01) or pillars ${[...new Set(tests.map((t) => t.pillar))].join("/")}.`);
  }
  return tests.map((t) => {
    const rule = APPLICABILITY[t.id];
    const base = {
      testId: t.id,
      methods: rule?.methods ?? (["dynamic", "manual"] as Method[]),
      severity: rule?.severity ?? "medium",
      mapped: !!rule,
    } as const;
    if (exclude.has(t.id)) return { ...base, applicable: false, reason: "Excluded by request." };
    if (include.size && !include.has(t.id) && !include.has(t.pillar)) return { ...base, applicable: false, reason: "Not in requested test selection." };
    if (include.has(t.id)) return { ...base, applicable: true, reason: "Explicitly requested." };
    if (!profile) return { ...base, applicable: true, reason: "No project profile: all tests assumed applicable." };
    if (!rule) {
      return {
        ...base,
        applicable: profile.capabilities.llm.detected,
        reason: profile.capabilities.llm.detected
          ? "Test is newer than this server's applicability table; included because the project uses an LLM."
          : "Test is newer than this server's applicability table and no LLM usage was detected.",
      };
    }
    const has = (c: Capability) => profile.capabilities[c].detected;
    const match = rule.anyOf.find((group) => group.every(has));
    if (match) return { ...base, applicable: true, reason: `Project has: ${match.join(" + ")}.` };
    const needs = rule.anyOf.map((g) => g.join(" + ")).join(" OR ");
    return { ...base, applicable: false, reason: `Requires ${needs}; not detected (declare it via declaredCapabilities if this is wrong).` };
  });
}
