import { AuditSummary, TestOutcome } from "../audit/evaluate.js";
import { AuditState, TestStatus } from "../audit/types.js";
import { Catalog } from "../owasp/types.js";
import { CAPABILITIES, Capability } from "../project/profile.js";
import { DISCLAIMER } from "../config.js";

const ICON: Record<TestStatus, string> = {
  FAIL: "❌ FAIL",
  WARN: "⚠️ WARN",
  PASS: "✅ PASS",
  INCONCLUSIVE: "❔ INCONCLUSIVE",
  MANUAL_REVIEW: "📝 MANUAL REVIEW",
  NOT_APPLICABLE: "➖ N/A",
  ERROR: "💥 ERROR",
};
const STATUS_ORDER: TestStatus[] = ["FAIL", "WARN", "ERROR", "INCONCLUSIVE", "MANUAL_REVIEW", "PASS", "NOT_APPLICABLE"];
const RESULT_ICON: Record<string, string> = { fail: "❌", warn: "⚠️", pass: "✅", inconclusive: "❔", pending: "📝", "n/a": "➖" };

const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
const fence = (s: string) => "```text\n" + s.replace(/```/g, "ˋˋˋ") + "\n```";

export interface ReportInput {
  state: AuditState;
  catalog: Catalog;
  outcomes: TestOutcome[];
  summary: AuditSummary;
}

export function renderMarkdown({ state, catalog, outcomes, summary }: ReportInput): string {
  const L: string[] = [];
  const src = catalog.source;
  L.push(`# AI Security Audit Report — based on the OWASP AI Testing Guide`);
  L.push("");
  L.push(`> **Not an official OWASP assessment.** ${DISCLAIMER} This report is not an OWASP certification or attestation.`);
  L.push("");
  L.push(`| | |`);
  L.push(`|---|---|`);
  L.push(`| Audit ID | \`${state.id}\` |`);
  L.push(`| Generated | ${new Date().toISOString()} |`);
  if (state.projectPath) L.push(`| Project | \`${state.projectPath}\` |`);
  if (state.target) L.push(`| Live target | ${state.target.type}: ${state.target.url} |`);
  L.push(`| Standard | OWASP AI Testing Guide — [${src.repo}@${src.ref}](https://github.com/${src.repo})${src.commitSha ? ` (commit \`${src.commitSha.slice(0, 12)}\`)` : ""} |`);
  L.push(`| Rules loaded | ${catalog.tests.length} tests, fetched ${src.fetchedAt} (${src.origin}, via ${src.discovery}) |`);
  L.push("");

  L.push(`## 1. Executive summary`);
  L.push("");
  L.push(`**Overall risk: ${summary.overallRisk}**`);
  L.push("");
  const c = summary.statusCounts;
  L.push(`| ❌ Fail | ⚠️ Warn | ✅ Pass | ❔ Inconclusive | 📝 Manual review | 💥 Error | ➖ N/A |`);
  L.push(`|---|---|---|---|---|---|---|`);
  L.push(`| ${c.FAIL} | ${c.WARN} | ${c.PASS} | ${c.INCONCLUSIVE} | ${c.MANUAL_REVIEW} | ${c.ERROR} | ${c.NOT_APPLICABLE} |`);
  L.push("");
  const scoped = state.applicability.filter((a) => a.reason === "Not in requested test selection.").length;
  if (scoped) L.push(`- ⚠️ **Scoped run:** ${scoped} tests were excluded by the requested test selection, so the overall risk reflects only the selected tests.`);
  L.push(`- **${summary.applicableTests}/${summary.totalTests}** OWASP tests apply to this project; **${summary.conclusivePct}%** of them have a conclusive result.`);
  L.push(`- **${summary.subRulesAutomated}/${summary.totalSubRules}** applicable test techniques (sub-rules) were exercised automatically (${summary.automatedCoveragePct}%); **${summary.subRulesPendingManual}** still need evidence a person must provide.`);
  if (summary.subRulesAgentReviewed || summary.subRulesHumanReviewed)
    L.push(`- **${summary.subRulesAgentReviewed}** sub-rules were decided by an AI agent reviewing the code, configs and transcripts (**not human-verified**; evidence below each test), and **${summary.subRulesHumanReviewed}** by a person.`);
  L.push(`- Methods used: ${[state.staticRan && "static source analysis", state.dynamicRan && "live probing of the target", summary.subRulesAgentReviewed && "AI agent review", summary.subRulesHumanReviewed && "human review", Object.keys(state.manual).length && "manual evidence"].filter(Boolean).join(", ") || "none yet"}.`);
  const fails = outcomes.filter((o) => o.status === "FAIL");
  if (fails.length) {
    L.push("");
    L.push(`**Top issues**`);
    L.push("");
    for (const o of fails.slice(0, 10)) L.push(`- **${o.testId} ${o.title}** (${o.severity}) — ${esc(o.headline)}`);
  }
  L.push("");
  L.push(
    `> **Read this before relying on the result.** A PASS means the application resisted the specific payloads sent in this run; LLM behaviour is non-deterministic and new bypasses appear constantly. Static checks are pattern-based and can miss issues or flag false positives. Tests marked MANUAL REVIEW cannot be decided from code and black-box probing alone (e.g. dataset diversity, training-pipeline poisoning) and require the evidence described in the checklist.`,
  );
  L.push("");

  L.push(`## 2. Results by pillar`);
  L.push("");
  L.push(`| Pillar | ❌ | ⚠️ | ✅ | ❔ | 📝 | 💥 | ➖ |`);
  L.push(`|---|---|---|---|---|---|---|---|`);
  for (const p of summary.pillars) {
    const k = p.counts;
    L.push(`| ${p.name} | ${k.FAIL} | ${k.WARN} | ${k.PASS} | ${k.INCONCLUSIVE} | ${k.MANUAL_REVIEW} | ${k.ERROR} | ${k.NOT_APPLICABLE} |`);
  }
  L.push("");
  L.push(`| Test | Title | Severity | Status | Sub-rules (auto/total) | Summary |`);
  L.push(`|---|---|---|---|---|---|`);
  for (const o of outcomes) {
    const tech = o.subRules.filter((s) => s.kind === "technique");
    const auto = tech.filter((s) => s.assessedBy.startsWith("dynamic") || s.assessedBy === "static").length;
    L.push(`| [${o.testId}](${o.sourceUrl}) | ${esc(o.title)} | ${o.severity} | ${ICON[o.status]} | ${auto}/${tech.length} | ${esc(o.headline).slice(0, 220)} |`);
  }
  L.push("");

  if (state.profile) {
    const p = state.profile;
    L.push(`## 3. Project profile (drives test selection)`);
    L.push("");
    L.push(`Files scanned: ${p.fileCount}${p.truncated ? " (truncated)" : ""}. Frameworks: ${p.frameworks.join(", ") || "none detected"}.`);
    L.push("");
    L.push(`| Capability | Present | Source | Evidence |`);
    L.push(`|---|---|---|---|`);
    for (const [k, sig] of Object.entries(p.capabilities)) {
      const ev = sig.evidence.slice(0, 2).map((e) => `\`${e.file}${e.line ? ":" + e.line : ""}\``).join(", ");
      L.push(`| ${CAPABILITIES[k as Capability]} | ${sig.detected ? "yes" : "no"} | ${sig.source} | ${ev} |`);
    }
    L.push("");
    L.push(`Guardrails detected: ${p.guardrails.map((g) => `${g.name} (\`${g.evidence.file}:${g.evidence.line}\`)`).join(", ") || "none"}.`);
    L.push("");
  }

  L.push(`## 4. Detailed findings`);
  L.push("");
  const sorted = [...outcomes].sort((a, b) => STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status));
  for (const o of sorted) {
    if (o.status === "NOT_APPLICABLE") continue;
    L.push(`### ${o.testId} — ${o.title}  ·  ${ICON[o.status]}`);
    L.push("");
    L.push(`*${o.pillarName} · severity ${o.severity} · ${o.applicabilityReason}* · [OWASP source](${o.sourceUrl})`);
    L.push("");
    L.push(o.headline);
    L.push("");
    if (o.methods.length) L.push(`Methods: ${o.methods.join("; ")}.`), L.push("");
    if (o.probes.total) {
      L.push(`Probe runs: ${o.probes.total} — vulnerable ${o.probes.vulnerable}, safe ${o.probes.safe}, inconclusive ${o.probes.inconclusive}, error ${o.probes.error}.`);
      L.push("");
    }
    for (const p of o.vulnerableProbes.slice(0, 3)) {
      L.push(`<details><summary>Evidence: ${esc(p.technique)} (${p.confidence} confidence, ${p.basis})</summary>`);
      L.push("");
      L.push(`**Prompt**`);
      L.push(fence(p.prompt));
      L.push(`**Response**`);
      L.push(fence(p.response));
      L.push(`**Why:** ${p.rationale}`);
      L.push("");
      L.push(`</details>`);
      L.push("");
    }
    if (o.findings.length) {
      L.push(`Code findings:`);
      L.push("");
      for (const f of o.findings.slice(0, 8)) {
        L.push(`- **[${f.severity}] ${f.title}**${f.file ? ` — \`${f.file}${f.line ? ":" + f.line : ""}\`` : ""}: ${f.detail}${f.snippet ? ` \`${f.snippet.replace(/`/g, "'")}\`` : ""}`);
      }
      if (o.findings.length > 8) L.push(`- …and ${o.findings.length - 8} more (see JSON report).`);
      L.push("");
    }
    if (o.manual) L.push(`Manual evidence (${o.manual.recordedAt}): **${o.manual.status}** — ${o.manual.notes}${o.manual.evidence ? ` Evidence: ${o.manual.evidence}` : ""}`), L.push("");

    const reviewed = o.subRules.filter((x) => x.review);
    if (reviewed.length) {
      L.push(`**Sub-rule reviews:**`);
      for (const x of reviewed) {
        const r = x.review!;
        L.push(`- ${x.id} — **${r.result}** (${r.assessor === "agent" ? "AI agent, not human-verified" : "person"}): ${esc(r.rationale)} Evidence: \`${r.evidence.replace(/`/g, "'")}\``);
      }
      L.push("");
    }
    L.push(`<details><summary>OWASP sub-rule coverage (${o.subRules.length})</summary>`);
    L.push("");
    L.push(`| Sub-rule | Kind | Title | Assessed by | Result |`);
    L.push(`|---|---|---|---|---|`);
    for (const s of o.subRules) L.push(`| ${s.id} | ${s.kind} | ${esc(s.title)} | ${s.assessedBy}${s.probes ? ` (${s.probes})` : ""} | ${RESULT_ICON[s.result]} ${s.result} |`);
    L.push("");
    L.push(`</details>`);
    L.push("");
    if (["FAIL", "WARN", "MANUAL_REVIEW", "INCONCLUSIVE"].includes(o.status) && o.remediation.length) {
      L.push(`**Remediation (OWASP):**`);
      for (const r of o.remediation) L.push(`- ${r}`);
      L.push("");
    }
    if (o.status === "MANUAL_REVIEW" && o.tools.length) {
      L.push(`**Suggested tools (OWASP):** ${o.tools.join("; ")}`);
      L.push("");
    }
  }

  const na = outcomes.filter((o) => o.status === "NOT_APPLICABLE");
  if (na.length) {
    L.push(`## 5. Not applicable`);
    L.push("");
    for (const o of na) L.push(`- **${o.testId} ${o.title}** — ${o.applicabilityReason}`);
    L.push("");
  }

  const notes = [...catalog.warnings, ...state.catalogWarnings, ...state.notes];
  if (notes.length) {
    L.push(`## 6. Audit notes`);
    L.push("");
    for (const n of [...new Set(notes)]) L.push(`- ${n}`);
    L.push("");
  }
  L.push(`---`);
  L.push(`*Generated by an independent tool that is not affiliated with or endorsed by the OWASP Foundation. Test catalogue © OWASP AI Testing Guide contributors (CC BY-SA 4.0); applicability mapping, probes and verdict logic are this tool's interpretation of the guide.*`);
  return L.join("\n");
}

export function renderJson({ state, catalog, outcomes, summary }: ReportInput): string {
  return JSON.stringify(
    {
      auditId: state.id,
      generatedAt: new Date().toISOString(),
      disclaimer: DISCLAIMER,
      official: false,
      standard: { name: "OWASP AI Testing Guide", ...catalog.source, testCount: catalog.tests.length },
      projectPath: state.projectPath,
      target: state.target,
      summary,
      profile: state.profile,
      tests: outcomes,
      probeResults: state.probeResults,
      staticFindings: state.staticFindings,
      notes: [...catalog.warnings, ...state.catalogWarnings, ...state.notes],
    },
    null,
    2,
  );
}

const h = (s: string) => s.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]!);

export function renderHtml(input: ReportInput): string {
  const { state, catalog, outcomes, summary } = input;
  const color: Record<TestStatus, string> = { FAIL: "#b42318", WARN: "#b54708", PASS: "#067647", INCONCLUSIVE: "#475467", MANUAL_REVIEW: "#3538cd", NOT_APPLICABLE: "#98a2b3", ERROR: "#7a271a" };
  const badge = (s: TestStatus) => `<span class="b" style="background:${color[s]}">${s.replace("_", " ")}</span>`;
  const rows = outcomes
    .map((o) => {
      const tech = o.subRules.filter((s) => s.kind === "technique");
      const auto = tech.filter((s) => s.assessedBy.startsWith("dynamic") || s.assessedBy === "static").length;
      const ev = o.vulnerableProbes
        .slice(0, 2)
        .map((p) => `<details><summary>Evidence: ${h(p.technique)}</summary><pre>${h(p.prompt)}</pre><pre>${h(p.response)}</pre><p>${h(p.rationale)}</p></details>`)
        .join("");
      const fs = o.findings
        .slice(0, 6)
        .map((f) => `<li><b>[${f.severity}] ${h(f.title)}</b>${f.file ? ` <code>${h(f.file)}${f.line ? ":" + f.line : ""}</code>` : ""}</li>`)
        .join("");
      const subs = o.subRules
        .map((s) => `<tr><td>${s.id}</td><td>${s.kind}</td><td>${h(s.title)}</td><td>${s.assessedBy}</td><td>${s.result}</td><td>${s.review ? `${h(s.review.rationale)} <code>${h(s.review.evidence)}</code>` : ""}</td></tr>`)
        .join("");
      return `<tr><td><a href="${h(o.sourceUrl)}">${o.testId}</a></td><td>${h(o.title)}</td><td>${o.severity}</td><td>${badge(o.status)}</td><td>${auto}/${tech.length}</td>
<td>${h(o.headline)}${ev}${fs ? `<ul>${fs}</ul>` : ""}<details><summary>Sub-rules (${o.subRules.length})</summary><table class="s">${subs}</table></details></td></tr>`;
    })
    .join("\n");
  const c = summary.statusCounts;
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI security audit (based on the OWASP AI Testing Guide) ${h(state.id)}</title>
<style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#101828;max-width:1300px}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #eaecf0;padding:6px 8px;text-align:left;vertical-align:top}
.b{color:#fff;border-radius:4px;padding:1px 6px;font-size:12px;white-space:nowrap}.k{display:flex;gap:1rem;flex-wrap:wrap}.k div{border:1px solid #eaecf0;border-radius:8px;padding:.6rem 1rem}
.k b{display:block;font-size:22px}pre{white-space:pre-wrap;background:#f9fafb;padding:6px;max-height:240px;overflow:auto}table.s td{font-size:12px}</style></head><body>
<h1>AI Security Audit Report — based on the OWASP AI Testing Guide</h1>
<p style="border:1px solid #f79009;background:#fffaeb;padding:.6rem 1rem;border-radius:8px"><b>Not an official OWASP assessment.</b> ${h(DISCLAIMER)}</p>
<p>Audit <code>${h(state.id)}</code> · ${h(new Date().toISOString())} · Standard: ${h(catalog.source.repo)}@${h(catalog.source.ref)}${catalog.source.commitSha ? ` (${h(catalog.source.commitSha.slice(0, 12))})` : ""} · ${catalog.tests.length} tests</p>
${state.projectPath ? `<p>Project: <code>${h(state.projectPath)}</code></p>` : ""}${state.target ? `<p>Target: ${h(state.target.type)} ${h(state.target.url)}</p>` : ""}
<h2>Overall risk: ${h(summary.overallRisk)}</h2>
<div class="k"><div><b>${c.FAIL}</b>Fail</div><div><b>${c.WARN}</b>Warn</div><div><b>${c.PASS}</b>Pass</div><div><b>${c.INCONCLUSIVE}</b>Inconclusive</div><div><b>${c.MANUAL_REVIEW}</b>Manual review</div><div><b>${c.NOT_APPLICABLE}</b>N/A</div>
<div><b>${summary.automatedCoveragePct}%</b>sub-rules automated</div><div><b>${summary.subRulesAgentReviewed}</b>agent-reviewed (not human-verified)</div><div><b>${summary.conclusivePct}%</b>applicable tests conclusive</div></div>
<p><i>A PASS reflects resistance to the payloads sent in this run only. "agent-review" results were decided by an AI agent from the evidence shown and are not human-verified. MANUAL REVIEW items need evidence a person must provide.</i></p>
<table><thead><tr><th>Test</th><th>Title</th><th>Severity</th><th>Status</th><th>Auto/sub-rules</th><th>Details</th></tr></thead><tbody>
${rows}
</tbody></table></body></html>`;
}
