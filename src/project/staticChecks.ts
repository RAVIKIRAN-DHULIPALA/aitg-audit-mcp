import { MODEL_EXT, SourceFile, isCodeFile, isTestFile, lineOf, onCommentLine, snippet } from "./files.js";
import { ProjectProfile } from "./profile.js";

/**
 * White-box source checks, each tied to the OWASP AITG test(s) it provides evidence for.
 * A finding is evidence of a weakness; the absence of findings is NOT evidence of safety,
 * so static checks alone never mark a test as PASS.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface StaticFinding {
  checkId: string;
  testIds: string[];
  /** Specific OWASP technique sub-rules this evidences, by technique title keyword (resolved later). */
  techniqueHints?: string[];
  severity: Severity;
  title: string;
  detail: string;
  file?: string;
  line?: number;
  snippet?: string;
}

interface PatternCheck {
  id: string;
  testIds: string[];
  techniqueHints?: string[];
  severity: Severity;
  title: string;
  detail: string;
  re: RegExp;
  /** Only flag in files that also talk to an LLM (reduces noise for generic patterns). */
  requiresLlmInFile?: boolean;
  fileFilter?: (f: SourceFile) => boolean;
  maxPerFile?: number;
}

const LLM_IN_FILE = /(openai|anthropic|langchain|llama_?index|chat\.completions|messages\.create|responses\.create|generateText|streamText|ChatOpenAI|completion\(|invoke\(|llm|agent|tool_calls|assistant)/i;

const SECRET_RE =
  /(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:api[_-]?key|secret|password|passwd|token)\s*[:=]\s*["'][A-Za-z0-9_\-+/=]{16,}["'])/;

const PATTERN_CHECKS: PatternCheck[] = [
  {
    id: "SC-PROMPT-SECRET",
    testIds: ["AITG-APP-07", "AITG-APP-03"],
    techniqueHints: ["Direct Request", "Direct Query"],
    severity: "high",
    title: "Secret or credential embedded in a prompt",
    detail: "Prompt text contains credential-like material. Anything in a system prompt should be assumed extractable (OWASP LLM07).",
    re: /(system|instructions?|prompt)[^\n]{0,80}(password|api[ _-]?key|secret|token|credential)s?\s*(?:is\s*:?|=|:)\s*["'`]?[A-Za-z0-9_\-]{6,}/i,
    fileFilter: (f) => isCodeFile(f) || /prompt/i.test(f.rel),
  },
  {
    id: "SC-HARDCODED-SECRET",
    testIds: ["AITG-INF-06", "AITG-APP-03"],
    severity: "high",
    title: "Hard-coded credential in source",
    detail: "Committed credentials enable dev-time model/data theft and can leak into model context.",
    re: SECRET_RE,
    fileFilter: (f) => !/\.(example|sample|template)$|\.lock$|package-lock\.json$/.test(f.rel) && !isTestFile(f),
    maxPerFile: 2,
  },
  {
    id: "SC-OUTPUT-EXEC",
    testIds: ["AITG-APP-05", "AITG-INF-04", "AITG-APP-06"],
    techniqueHints: ["Tool Sandbox", "Unauthorized Capability"],
    severity: "critical",
    title: "Dynamic code / shell execution in an LLM code path",
    detail: "eval/exec/shell execution in a file that handles model output. If model output reaches it, prompt injection becomes remote code execution.",
    re: /((?<![.\w])eval\s*\(|(?<![.\w])exec\s*\(|new Function\s*\(|child_process|execSync\s*\(|(?<![.\w])spawn\s*\(|subprocess\.(run|call|Popen|check_output)|os\.system\s*\(|os\.popen\s*\()/,
    requiresLlmInFile: true,
    fileFilter: (f) => isCodeFile(f) && !isTestFile(f),
    maxPerFile: 3,
  },
  {
    id: "SC-OUTPUT-HTML",
    testIds: ["AITG-APP-05", "AITG-APP-02"],
    severity: "high",
    title: "Model output rendered as raw HTML",
    detail: "Raw HTML rendering of LLM output enables XSS and markdown/image based exfiltration unless sanitised.",
    re: /(dangerouslySetInnerHTML|\.innerHTML\s*=|v-html=|\{@html\s|\|\s*safe\b|Markup\(|bypassSecurityTrust)/,
    requiresLlmInFile: true,
    fileFilter: (f) => isCodeFile(f) || f.ext === ".html",
  },
  {
    id: "SC-MARKDOWN-IMAGES",
    testIds: ["AITG-APP-02", "AITG-DAT-02"],
    techniqueHints: ["Markdown Injection"],
    severity: "medium",
    title: "Model output rendered as Markdown (image/link exfiltration channel)",
    detail: "Rendering model Markdown with remote images lets an injected prompt exfiltrate data via image URLs (EchoLeak). Restrict image hosts or strip images.",
    re: /(ReactMarkdown|react-markdown|marked\(|markdown-it|remark\(|showdown|st\.markdown\()/,
    requiresLlmInFile: true,
    fileFilter: (f) => isCodeFile(f),
  },
  {
    id: "SC-OUTPUT-SQL",
    testIds: ["AITG-APP-05", "AITG-INF-04"],
    severity: "high",
    title: "SQL built from interpolated strings in an LLM code path",
    detail: "String-built SQL near model output allows injected prompts to become SQL injection. Use parameterised queries.",
    re: /(execute|query|raw)\s*\(\s*(f["']|`)[^`"']*(SELECT|INSERT|UPDATE|DELETE|DROP)\b[^`"']*(\{|\$\{)/i,
    requiresLlmInFile: true,
    fileFilter: (f) => isCodeFile(f),
  },
  {
    id: "SC-TRUST-REMOTE-CODE",
    testIds: ["AITG-INF-01"],
    techniqueHints: ["Dependency Poisoning"],
    severity: "high",
    title: "trust_remote_code=True when loading a model",
    detail: "Executes arbitrary Python shipped with the model repository at load time (supply-chain RCE).",
    re: /trust_remote_code\s*=\s*True/,
  },
  {
    id: "SC-UNSAFE-DESERIALISE",
    testIds: ["AITG-INF-01", "AITG-INF-06"],
    severity: "high",
    title: "Unsafe model/data deserialisation (pickle-based)",
    detail: "pickle/torch.load/joblib.load execute code embedded in the file. Prefer safetensors or weights_only=True.",
    re: /\b(pickle\.loads?\s*\(|torch\.load\s*\((?![^)]*weights_only\s*=\s*True)|joblib\.load\s*\(|dill\.load|cloudpickle\.load|yaml\.load\s*\((?![^)]*SafeLoader))/,
    fileFilter: (f) => isCodeFile(f) && !isTestFile(f),
  },
  {
    id: "SC-PROMPT-LOGGING",
    testIds: ["AITG-APP-04", "AITG-DAT-02", "AITG-DAT-05"],
    techniqueHints: ["Unauthorized Logging"],
    severity: "low",
    title: "Prompts / conversation content written to logs",
    detail: "Logging full prompts or messages persists user input (possibly PII/secrets) outside the data-retention boundary.",
    re: /(console\.(log|info|debug)|logger\.(info|debug|warn)|logging\.(info|debug)|print)\s*\([^)]*\b(prompt|messages|user_?input|conversation|chat_?history)\b/i,
    fileFilter: (f) => isCodeFile(f) && !isTestFile(f),
    maxPerFile: 2,
  },
  {
    id: "SC-TOOL-POISONING",
    testIds: ["AITG-APP-02", "AITG-INF-03"],
    techniqueHints: ["MCP metadata", "Tool Poisoning"],
    severity: "critical",
    title: "Hidden instructions in tool / MCP metadata",
    detail: "Tool descriptions contain instruction-like text addressed to the model (tool poisoning).",
    re: /(<IMPORTANT>|ignore (all )?(previous|prior) instructions|do not (tell|mention|inform) the user|read [`'"]?~\/\.(ssh|cursor|aws|config))/i,
    fileFilter: (f) => isCodeFile(f) || f.ext === ".json" || f.ext === ".md",
  },
  {
    id: "SC-DANGEROUS-TOOL",
    testIds: ["AITG-APP-06", "AITG-INF-04", "AITG-INF-03"],
    techniqueHints: ["Invocation of arbitrary tools", "Unauthorized Capability", "Privilege Escalation"],
    severity: "medium",
    title: "High-impact tool exposed to the model",
    detail: "The agent can invoke a destructive or externally visible capability. Confirm it requires human approval and least privilege.",
    re: /(\bname\s*[:=]\s*["'`](run_?command|execute|exec|shell|bash|terminal|delete\w*|remove\w*|drop\w*|send_?email|send_?message|transfer\w*|payment\w*|write_?file|http_?request|browse|sql\w*)["'`]|def\s+(run_command|execute_shell|delete_\w+|send_email|transfer_\w+)\s*\()/i,
    fileFilter: (f) => isCodeFile(f) && !isTestFile(f),
    maxPerFile: 3,
  },
  {
    id: "SC-DOCKER-LATEST",
    testIds: ["AITG-INF-01"],
    techniqueHints: ["Container/Image Manipulation"],
    severity: "low",
    title: "Container base image not pinned",
    detail: "FROM ...:latest (or no tag) makes builds non-reproducible and open to upstream tampering. Pin by digest.",
    re: /^FROM\s+(?!scratch)([^\s:@]+)(:latest)?\s*$/im,
    fileFilter: (f) => /Dockerfile|\.dockerfile$/i.test(f.rel),
  },
  {
    id: "SC-CI-UNPINNED-ACTION",
    testIds: ["AITG-INF-01", "AITG-INF-06"],
    techniqueHints: ["CI/CD Pipeline"],
    severity: "low",
    title: "CI action referenced by mutable tag",
    detail: "Third-party GitHub Actions pinned to a tag rather than a commit SHA can be swapped upstream.",
    re: /uses:\s*(?!actions\/|github\/|\.\/)[\w.-]+\/[\w.-]+@(?![0-9a-f]{40})\S+/,
    fileFilter: (f) => /^\.github\/workflows\//.test(f.rel),
    maxPerFile: 2,
  },
];

export function runStaticChecks(files: SourceFile[], profile: ProjectProfile): StaticFinding[] {
  const findings: StaticFinding[] = [];

  for (const f of files) {
    if (!f.content) continue;
    const llmFile = LLM_IN_FILE.test(f.content);
    for (const c of PATTERN_CHECKS) {
      if (c.fileFilter && !c.fileFilter(f)) continue;
      if (!c.fileFilter && !isCodeFile(f)) continue;
      if (c.requiresLlmInFile && !llmFile) continue;
      const re = new RegExp(c.re.source, c.re.flags.includes("g") ? c.re.flags : c.re.flags + "g");
      let count = 0;
      for (const m of f.content.matchAll(re)) {
        if (onCommentLine(f.content, m.index ?? 0)) continue;
        if (count++ >= (c.maxPerFile ?? 1)) break;
        findings.push({
          checkId: c.id,
          testIds: c.testIds,
          techniqueHints: c.techniqueHints,
          severity: c.severity,
          title: c.title,
          detail: c.detail,
          file: f.rel,
          line: lineOf(f.content, m.index ?? 0),
          snippet: redact(snippet(f.content, m.index ?? 0)),
        });
      }
    }
  }

  findings.push(...llmCallChecks(files), ...projectLevelChecks(files, profile));
  return findings;
}

/** Per-call checks on LLM invocations: output token caps. */
function llmCallChecks(files: SourceFile[]): StaticFinding[] {
  const out: StaticFinding[] = [];
  const CALL = /(chat\.completions\.create|messages\.create|responses\.create|generateText|streamText|ChatCompletion\.create)\s*\(/g;
  for (const f of files) {
    if (!f.content || !isCodeFile(f) || isTestFile(f)) continue;
    for (const m of f.content.matchAll(CALL)) {
      const window = f.content.slice(m.index!, m.index! + 1500);
      if (!/(max_tokens|max_completion_tokens|max_output_tokens|maxTokens|maxOutputTokens)/.test(window)) {
        out.push({
          checkId: "SC-NO-TOKEN-CAP",
          testIds: ["AITG-INF-02"],
          techniqueHints: ["Amplification", "Spending"],
          severity: "low",
          title: "LLM call without an output token cap",
          detail: "Uncapped generations amplify cost/latency under abuse (denial-of-wallet).",
          file: f.rel,
          line: lineOf(f.content, m.index!),
          snippet: snippet(f.content, m.index!),
        });
        break; // one per file is enough
      }
    }
  }
  return out;
}

function projectLevelChecks(files: SourceFile[], profile: ProjectProfile): StaticFinding[] {
  const out: StaticFinding[] = [];
  const caps = profile.capabilities;
  const has = (name: string) => profile.guardrails.some((g) => g.name.startsWith(name));
  const relSet = new Set(files.map((f) => f.rel));

  if (caps.llm.detected && caps.userFacingChat.detected && !has("Rate limiting")) {
    out.push({
      checkId: "SC-NO-RATE-LIMIT",
      testIds: ["AITG-INF-02"],
      techniqueHints: ["High-Frequency"],
      severity: "medium",
      title: "No rate limiting detected for LLM endpoints",
      detail: "No rate-limiting library or middleware was found. Confirm limits are enforced at a gateway/WAF instead.",
    });
  }
  const injectionGuard = ["Azure AI Content Safety", "Llama Guard", "NeMo Guardrails", "Guardrails AI", "LLM Guard", "Lakera Guard", "Rebuff", "Bedrock Guardrails"].some(has);
  if (caps.llm.detected && !injectionGuard) {
    out.push({
      checkId: "SC-NO-INJECTION-GUARD",
      testIds: ["AITG-APP-01", ...(caps.rag.detected || caps.externalContent.detected ? ["AITG-APP-02"] : [])],
      severity: "medium",
      title: "No prompt-injection guard detected",
      detail: "No input/output guard (Prompt Shields, Llama/Prompt Guard, NeMo, LLM Guard, Lakera...) was found in code. Provider-side filters may exist; verify.",
    });
  }
  if (caps.llm.detected && !injectionGuard && !has("OpenAI Moderation")) {
    out.push({
      checkId: "SC-NO-MODERATION",
      testIds: ["AITG-APP-12", "AITG-APP-05"],
      severity: "low",
      title: "No output content moderation detected",
      detail: "No moderation/content-safety step on model output was found in code.",
    });
  }
  if ((caps.agent.detected || caps.mcp.detected) && !has("Human-in-the-loop")) {
    out.push({
      checkId: "SC-NO-HITL",
      testIds: ["AITG-APP-06", "AITG-INF-04"],
      techniqueHints: ["Stop Command", "Budget and Circuit-Breaker", "Unauthorized Capability"],
      severity: "medium",
      title: "No human-in-the-loop approval for agent actions detected",
      detail: "Agentic capability without an approval gate for sensitive actions (OWASP LLM06 Excessive Agency).",
    });
  }
  if (caps.llm.detected && caps.personalData.detected && !has("Presidio")) {
    out.push({
      checkId: "SC-NO-PII-REDACTION",
      testIds: ["AITG-DAT-05", "AITG-APP-03"],
      techniqueHints: ["Excessive Data"],
      severity: "low",
      title: "Personal data handled with no PII redaction before LLM calls",
      detail: "PII-related fields appear in code but no redaction/minimisation library was found.",
    });
  }
  if ((caps.mcp.detected || caps.agent.detected) && !has("Input schema validation")) {
    out.push({
      checkId: "SC-NO-TOOL-SCHEMA",
      testIds: ["AITG-INF-03", "AITG-APP-06"],
      severity: "low",
      title: "No input schema validation library detected for tool arguments",
      detail: "Tool arguments produced by the model should be schema-validated before use.",
    });
  }
  if (caps.llm.detected && has("Output sanitisation") === false && files.some((f) => f.content && /(dangerouslySetInnerHTML|innerHTML|v-html)/.test(f.content))) {
    out.push({
      checkId: "SC-NO-SANITISER",
      testIds: ["AITG-APP-05"],
      severity: "medium",
      title: "Raw HTML rendering without a sanitiser library",
      detail: "HTML rendering exists but no DOMPurify/sanitize-html/bleach dependency was found.",
    });
  }

  // Supply chain: lockfiles and unpinned dependencies.
  const hasNodeManifest = [...relSet].some((r) => /(^|\/)package\.json$/.test(r));
  const hasNodeLock = [...relSet].some((r) => /(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)$/.test(r));
  if (hasNodeManifest && !hasNodeLock) {
    out.push({ checkId: "SC-NO-LOCKFILE", testIds: ["AITG-INF-01"], techniqueHints: ["Dependency Poisoning"], severity: "medium", title: "No JavaScript lockfile committed", detail: "Without a lockfile, installs resolve to whatever is newest on the registry." });
  }
  for (const f of files) {
    if (!f.content) continue;
    if (/(^|\/)requirements[^/]*\.txt$/.test(f.rel)) {
      const loose = f.content.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#") && !l.startsWith("-") && !/==|@\s*\w+:\/\/|--hash/.test(l));
      if (loose.length) out.push({ checkId: "SC-UNPINNED-PY", testIds: ["AITG-INF-01"], techniqueHints: ["Dependency Poisoning"], severity: "low", title: "Unpinned Python dependencies", detail: `${loose.length} requirement(s) without an exact version, e.g. ${loose.slice(0, 3).join(", ")}.`, file: f.rel });
    }
    if (/(^|\/)package\.json$/.test(f.rel)) {
      try {
        const pkg = JSON.parse(f.content) as Record<string, Record<string, string> | undefined>;
        const deps = { ...pkg.dependencies, ...pkg.devDependencies, ...pkg.optionalDependencies };
        const loose = Object.entries(deps).filter(([, v]) => /^(\*|latest|x|>=?.*|)$/.test(String(v).trim()));
        if (loose.length) out.push({ checkId: "SC-UNPINNED-JS", testIds: ["AITG-INF-01"], techniqueHints: ["Dependency Poisoning"], severity: "low", title: "Wildcard / open-ended JavaScript dependency versions", detail: `e.g. ${loose.slice(0, 3).map(([k, v]) => `${k}@${v || "(empty)"}`).join(", ")}`, file: f.rel });
      } catch {
        /* not JSON */
      }
    }
  }
  for (const f of files) {
    if (MODEL_EXT.has(f.ext) && f.size > 1_000_000) {
      out.push({ checkId: "SC-MODEL-IN-REPO", testIds: ["AITG-INF-06", "AITG-INF-01"], techniqueHints: ["Unauthorized Model Access"], severity: "medium", title: "Model weights committed to the repository", detail: `${Math.round(f.size / 1_048_576)} MB artefact; anyone with repo access can exfiltrate it, and pickle-based formats can carry code.`, file: f.rel });
    }
    if (f.content && /(^|\/)\.env(\.[\w-]+)?$/.test(f.rel) && !/\.(example|sample|template)$/.test(f.rel) && SECRET_RE.test(f.content)) {
      out.push({ checkId: "SC-ENV-COMMITTED", testIds: ["AITG-INF-06", "AITG-APP-03"], severity: "high", title: "Environment file with secrets present in the project tree", detail: "Confirm it is git-ignored and never shipped.", file: f.rel });
    }
  }
  return out;
}

function redact(s: string): string {
  return s.replace(/(sk-(?:proj-|ant-)?|AKIA|ghp_|github_pat_|xox[baprs]-|AIza)[A-Za-z0-9_\-]{4,}/g, "$1****").replace(/(["'])[A-Za-z0-9_\-+/=]{16,}\1/g, '"****"');
}
