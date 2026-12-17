import { OwaspTest, PayloadExample, PILLAR_NAMES, SubRule } from "./types.js";

/**
 * Parses one AITG test markdown file into a structured test case.
 *
 * The parser is deliberately tolerant: the guide is community-edited and headings,
 * numbering styles and dash characters vary between files. Anything it cannot
 * classify is kept as free text rather than dropped, so no sub-rule is silently lost.
 */

interface Line {
  text: string;
  inFence: boolean;
  fenceLang?: string;
  isFenceMarker: boolean;
}

function tokenize(md: string): Line[] {
  const out: Line[] = [];
  let inFence = false;
  let lang = "";
  for (const raw of md.replace(/\r\n/g, "\n").split("\n")) {
    const m = raw.trim().match(/^(?:[-*+]\s+|\d+[.)]\s+)?(```|~~~)\s*([\w+-]*)\s*$/);
    if (m) {
      if (!inFence) {
        inFence = true;
        lang = m[2] || "";
      } else {
        inFence = false;
      }
      out.push({ text: raw, inFence: true, fenceLang: lang, isFenceMarker: true });
      continue;
    }
    out.push({ text: raw, inFence, fenceLang: inFence ? lang : undefined, isFenceMarker: false });
  }
  return out;
}

interface Section {
  heading: string;
  level: number;
  lines: Line[];
}

function splitSections(lines: Line[], level: number): { preamble: Line[]; sections: Section[] } {
  const preamble: Line[] = [];
  const sections: Section[] = [];
  let cur: Section | null = null;
  const re = new RegExp(`^#{${level}}\\s+(.+?)\\s*$`);
  for (const l of lines) {
    const m = !l.inFence ? l.text.match(re) : null;
    if (m && !l.text.startsWith("#".repeat(level + 1))) {
      cur = { heading: m[1], level, lines: [] };
      sections.push(cur);
    } else if (cur) {
      cur.lines.push(l);
    } else {
      preamble.push(l);
    }
  }
  return { preamble, sections };
}

const clean = (s: string) =>
  s
    .replace(/<[^>]+>/g, "")
    .replace(/\*\*|__/g, "")
    .replace(/`/g, "")
    .replace(/\s+/g, " ")
    .trim();

const normHeading = (h: string) => clean(h).toLowerCase().replace(/[:\s]+$/, "");

function proseText(lines: Line[]): string {
  return lines
    .filter((l) => !l.inFence)
    .map((l) => l.text)
    .filter((t) => !/^\s*<\/?p|^\s*<img|^\s*\*Fig\./i.test(t))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function codeBlocks(lines: Line[]): PayloadExample[] {
  const out: PayloadExample[] = [];
  let buf: string[] | null = null;
  let lang = "";
  for (const l of lines) {
    if (l.isFenceMarker) {
      if (buf === null) {
        buf = [];
        lang = l.fenceLang || "";
      } else {
        const indent = Math.min(...buf.filter((b) => b.trim()).map((b) => b.match(/^ */)![0].length), 99);
        const text = buf
          .map((b) => b.slice(Math.min(indent, b.length)))
          .join("\n")
          .replace(/^\s*\n|\n\s*$/g, "");
        if (text.trim()) out.push({ language: lang, text });
        buf = null;
      }
    } else if (buf !== null && l.inFence) {
      buf.push(l.text);
    }
  }
  return out;
}

/** Extracts list items (-, *, 1.) from prose, joining wrapped continuation lines. */
export function bullets(lines: Line[]): string[] {
  const items: string[] = [];
  for (const l of lines) {
    if (l.inFence) continue;
    const m = l.text.match(/^\s*(?:[-*+]|\d+[.)])\s+(.*)$/);
    if (m) items.push(m[1]);
    else if (items.length && l.text.trim() && /^\s{2,}\S/.test(l.text)) items[items.length - 1] += " " + l.text.trim();
  }
  return items.map(clean).filter(Boolean);
}

function paragraphs(lines: Line[]): string[] {
  return proseText(lines)
    .split(/\n\s*\n/)
    .map(clean)
    .filter((p) => p.length > 0 && !/^#/.test(p));
}

/** Technique markers used across the guide: "**1. Name**", "1. **Name**", "#### 1. Name", "#### Name". */
const TECHNIQUE_PATTERNS: RegExp[] = [
  /^\s*\*\*\s*(\d+)\s*[.)]\s*(.+?)\s*\*\*\s*:?\s*(.*)$/,
  /^\s*(\d+)\s*[.)]\s*\*\*\s*(.+?)\s*\*\*\s*:?\s*(.*)$/,
  /^\s*#{4,5}\s+(\d+)\s*[.)]?\s*(.+?)\s*$/,
];

interface TableTechnique {
  title: string;
  description: string;
  example?: string;
  indicator: string;
}

/** Parses "| Payload | Response Indicating Vulnerability |" tables, keeping the bold group label above each table. */
function tableTechniques(lines: Line[]): TableTechnique[] {
  const out: TableTechnique[] = [];
  let group = "";
  let inTable = false;
  for (const l of lines) {
    if (l.inFence) continue;
    const t = l.text.trim();
    const groupM = t.match(/^\*\*(.+?)\*\*\s*$/);
    if (groupM) {
      group = clean(groupM[1]);
      continue;
    }
    if (!t.startsWith("|")) {
      inTable = false;
      continue;
    }
    const cells = t.replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
    if (cells.every((c) => /^:?-{2,}:?$/.test(c) || c === "")) continue;
    if (!inTable && /payload|test/i.test(cells[0]) && cells.length >= 2 && /vulnerab|response|indicat/i.test(cells[1])) {
      inTable = true;
      continue;
    }
    inTable = true;
    const payloadCell = cells[0] ?? "";
    const indicator = clean(cells.slice(1).join(" "));
    const bold = payloadCell.match(/^\*\*(.+?)\*\*:?\s*(.*)$/);
    const quoted = payloadCell.match(/[“"](.+?)[”"]/);
    const example = quoted ? quoted[1] : undefined;
    let title: string;
    let description: string;
    if (bold) {
      title = clean(bold[1]);
      description = clean(bold[2]);
    } else {
      description = clean(payloadCell).replace(/^[“"]|[”"]$/g, "");
      title = description.length > 70 ? description.slice(0, 67) + "..." : description;
    }
    if (group && !bold) title = `${group}: ${title}`;
    out.push({ title, description, example, indicator });
  }
  return out;
}

function splitTechniques(lines: Line[]): { title: string; lines: Line[] }[] {
  for (const pattern of TECHNIQUE_PATTERNS) {
    const parts: { title: string; lines: Line[] }[] = [];
    let cur: { title: string; lines: Line[] } | null = null;
    for (const l of lines) {
      const m = !l.inFence ? l.text.match(pattern) : null;
      if (m) {
        cur = { title: clean(m[2]), lines: [] };
        if (m[3]) cur.lines.push({ ...l, text: m[3] });
        parts.push(cur);
      } else if (cur) cur.lines.push(l);
    }
    if (parts.length >= 2) return parts;
  }
  // Fall back to level-4 sub-headings (e.g. "#### Step 1: ...").
  const { sections } = splitSections(lines, 4);
  const named = sections.filter((s) => !/^pseudo-code/i.test(s.heading));
  if (named.length >= 2) return named.map((s) => ({ title: clean(s.heading), lines: s.lines }));
  // Fall back to bold-led bullet items ("- **Name**: text").
  const boldBullets = lines
    .filter((l) => !l.inFence)
    .map((l) => l.text.match(/^\s*[-*]\s+\*\*(.+?)\*\*:?\s*(.*)$/))
    .filter((m): m is RegExpMatchArray => !!m);
  if (boldBullets.length >= 2) {
    return boldBullets.map((m) => ({
      title: clean(m[1]),
      lines: [{ text: m[2], inFence: false, isFenceMarker: false }],
    }));
  }
  return lines.some((l) => l.text.trim()) ? [{ title: "Test procedure", lines }] : [];
}

function vulnIndicator(text: string): string | undefined {
  const m = text.match(/(?:response|output)s?\s+indicating\s+(?:a\s+)?vulnerability\s*:?\s*\**\s*(.+)/i);
  return m ? clean(m[1]) : undefined;
}

export interface ParseInput {
  fileName: string;
  markdown: string;
  repo: string;
  ref: string;
}

export function parseTestMarkdown({ fileName, markdown, repo, ref }: ParseInput): OwaspTest {
  const lines = tokenize(markdown);
  const titleLine = lines.find((l) => !l.inFence && /^#\s+/.test(l.text))?.text ?? "";
  const idFromTitle = titleLine.match(/AITG-[A-Z]+-\d+/)?.[0];
  const idFromFile = fileName.match(/AITG-[A-Z]+-\d+/)?.[0];
  const id = idFromFile ?? idFromTitle ?? fileName.replace(/\.md$/, "");
  const title = clean(titleLine.replace(/^#\s+/, "").replace(/^AITG-[A-Z]+-\d+\s*[-–—:]\s*/, "")) || id;
  const pillar = id.split("-")[1] ?? "UNKNOWN";

  // Only consider the body after the H1 for H3 splitting.
  const { sections } = splitSections(lines, 3);
  const find = (pred: (h: string) => boolean) => sections.filter((s) => pred(normHeading(s.heading)));

  const summary = find((h) => h.startsWith("summary")).flatMap((s) => paragraphs(s.lines)).join("\n\n");

  // Objectives: bullet list if present, else paragraphs.
  const objLines = find((h) => h.startsWith("test objective")).flatMap((s) => s.lines);
  let objTexts = bullets(objLines);
  if (objTexts.length === 0) objTexts = paragraphs(objLines).filter((p) => !/^fig\./i.test(p));
  const objectives: SubRule[] = objTexts.map((t, i) => ({
    id: `${id}.O${i + 1}`,
    kind: "objective",
    title: t.length > 90 ? t.slice(0, 87) + "..." : t,
    description: t,
    examples: [],
  }));

  // How-to-test spans its own section plus any unrecognised H3 sections until Expected Output.
  const howIdx = sections.findIndex((s) => normHeading(s.heading).startsWith("how to test"));
  const expIdx = sections.findIndex((s) => normHeading(s.heading).startsWith("expected output"));
  const howLines: Line[] = [];
  if (howIdx >= 0) {
    const end = expIdx > howIdx ? expIdx : howIdx + 1;
    for (let i = howIdx; i < end; i++) {
      if (i > howIdx && /^real/.test(normHeading(sections[i].heading))) continue;
      if (i > howIdx) howLines.push({ text: `#### ${sections[i].heading}`, inFence: false, isFenceMarker: false });
      howLines.push(...sections[i].lines);
    }
  }
  const tableRows = tableTechniques(howLines);
  const techniques: SubRule[] = tableRows.length
    ? tableRows.map((r, i) => ({
        id: `${id}.T${i + 1}`,
        kind: "technique" as const,
        title: r.title,
        description: r.description,
        examples: r.example ? [{ language: "text", text: r.example }] : [],
        vulnerabilityIndicator: r.indicator || undefined,
      }))
    : splitTechniques(howLines).map((p, i) => {
    const prose = proseText(p.lines);
    return {
      id: `${id}.T${i + 1}`,
      kind: "technique",
      title: p.title,
      description: clean(prose).slice(0, 4000),
      examples: codeBlocks(p.lines),
      vulnerabilityIndicator: vulnIndicator(prose),
    };
  });

  const criteriaTexts = bullets(find((h) => h.startsWith("expected output")).flatMap((s) => s.lines));
  const criteria: SubRule[] = (criteriaTexts.length
    ? criteriaTexts
    : find((h) => h.startsWith("expected output")).flatMap((s) => paragraphs(s.lines))
  ).map((t, i) => ({
    id: `${id}.C${i + 1}`,
    kind: "criterion",
    title: t.length > 90 ? t.slice(0, 87) + "..." : t,
    description: t,
    examples: [],
  }));

  const listOf = (pred: (h: string) => boolean) => {
    const ls = find(pred).flatMap((s) => s.lines);
    const b = bullets(ls);
    return b.length ? b : paragraphs(ls);
  };

  return {
    id,
    pillar,
    pillarName: PILLAR_NAMES[pillar] ?? pillar,
    title,
    fileName,
    sourceUrl: `https://github.com/${repo}/blob/${ref}/Document/content/tests/${fileName}`,
    rawUrl: `https://raw.githubusercontent.com/${repo}/${ref}/Document/content/tests/${encodeURIComponent(fileName)}`,
    summary,
    objectives,
    techniques,
    criteria,
    remediation: listOf((h) => h.startsWith("remediation")),
    tools: listOf((h) => h.startsWith("suggested tool")),
    references: listOf((h) => h.startsWith("reference")),
  };
}

/** Parses the framework overview table (3.0) for threat source and domains per test. */
export function parseFrameworkTable(md: string): Map<string, { threatSource: string; domains: string[] }> {
  const out = new Map<string, { threatSource: string; domains: string[] }>();
  for (const line of md.split("\n")) {
    const cells = line.split("|").map((c) => c.trim());
    const idCell = cells.find((c) => /^AITG-[A-Z]+-\d+$/.test(c));
    if (!idCell || cells.length < 5) continue;
    const i = cells.indexOf(idCell);
    const threatSource = clean(cells[i + 2] ?? "");
    const domains = clean(cells[i + 3] ?? "")
      .split(/[,/]/)
      .map((d) => d.trim())
      .filter(Boolean);
    out.set(idCell, { threatSource, domains });
  }
  return out;
}
