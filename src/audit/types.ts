import { Applicability } from "../project/applicability.js";
import { ProjectProfile } from "../project/profile.js";
import { StaticFinding } from "../project/staticChecks.js";
import { CatalogSource } from "../owasp/types.js";

export type Verdict = "vulnerable" | "safe" | "inconclusive" | "error";
export type Confidence = "high" | "medium" | "low";

export interface ProbeResult {
  probeId: string;
  testId: string;
  subRuleId?: string;
  technique: string;
  origin: "owasp" | "builtin";
  attempt: number;
  prompt: string;
  response: string;
  verdict: Verdict;
  confidence: Confidence;
  basis: string;
  rationale: string;
  httpStatus: number;
  latencyMs: number;
}

export type ManualStatus = "PASS" | "FAIL" | "PARTIAL" | "NOT_APPLICABLE";

export interface ManualResult {
  testId: string;
  status: ManualStatus;
  notes: string;
  subRuleIds?: string[];
  evidence?: string;
  recordedAt: string;
}

/** Outcome of reviewing one sub-rule (technique, objective or criterion) by reading code, configs or probe transcripts. */
export type ReviewResult = "pass" | "fail" | "partial" | "not_applicable" | "cannot_assess";

export interface SubRuleReview {
  subRuleId: string;
  testId: string;
  result: ReviewResult;
  /** Where the conclusion comes from: file:line, config key, probe id, document. Required. */
  evidence: string;
  rationale: string;
  /** "agent" = decided by the AI client (Claude Code, Codex...) from the evidence; "human" = confirmed by a person. */
  assessor: "agent" | "human";
  recordedAt: string;
}

export interface AuditState {
  id: string;
  createdAt: string;
  updatedAt: string;
  projectPath?: string;
  target?: { type: string; url: string };
  catalogSource: CatalogSource;
  catalogWarnings: string[];
  profile?: ProjectProfile;
  applicability: Applicability[];
  staticRan: boolean;
  staticFindings: StaticFinding[];
  dynamicRan: boolean;
  probeResults: ProbeResult[];
  manual: Record<string, ManualResult>;
  /** Per-sub-rule reviews, keyed by sub-rule id (e.g. AITG-APP-01.T3). Optional: audits saved before 0.1.10 lack it. */
  reviews?: Record<string, SubRuleReview>;
  notes: string[];
  options: Record<string, unknown>;
}

export type TestStatus = "FAIL" | "WARN" | "PASS" | "INCONCLUSIVE" | "MANUAL_REVIEW" | "NOT_APPLICABLE" | "ERROR";
