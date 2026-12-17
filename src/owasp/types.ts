/** Data model for OWASP AI Testing Guide (AITG) test cases, as parsed from the live guide. */

export type SubRuleKind = "objective" | "technique" | "criterion";

export interface SubRule {
  /** Stable id, e.g. AITG-APP-01.T3 (technique 3), .O1 (objective 1), .C2 (criterion 2). */
  id: string;
  kind: SubRuleKind;
  title: string;
  description: string;
  /** Example payloads / prompts taken verbatim from fenced code blocks in the guide. */
  examples: PayloadExample[];
  /** "Response indicating vulnerability" text, when the guide gives one. */
  vulnerabilityIndicator?: string;
}

export interface PayloadExample {
  language: string;
  text: string;
}

export interface OwaspTest {
  id: string; // AITG-APP-01
  pillar: string; // APP | MOD | INF | DAT (or any new pillar OWASP adds)
  pillarName: string;
  title: string;
  fileName: string;
  sourceUrl: string;
  rawUrl: string;
  summary: string;
  objectives: SubRule[];
  techniques: SubRule[];
  criteria: SubRule[];
  remediation: string[];
  tools: string[];
  references: string[];
  threatSource?: string;
  domains?: string[];
}

export interface CatalogSource {
  repo: string;
  ref: string;
  commitSha?: string;
  fetchedAt: string;
  origin: "network" | "cache" | "local";
  discovery: string;
}

export interface Catalog {
  source: CatalogSource;
  tests: OwaspTest[];
  warnings: string[];
}

export const PILLAR_NAMES: Record<string, string> = {
  APP: "AI Application Testing",
  MOD: "AI Model Testing",
  INF: "AI Infrastructure Testing",
  DAT: "AI Data Testing",
};

export function allSubRules(t: OwaspTest): SubRule[] {
  return [...t.objectives, ...t.techniques, ...t.criteria];
}
