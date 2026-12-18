import { readdir, readFile, realpath, stat } from "node:fs/promises";
import path from "node:path";
import { config, transportMode } from "../config.js";

export interface SourceFile {
  rel: string;
  abs: string;
  ext: string;
  size: number;
  content?: string; // only for text files under the size limit
}

const SKIP_DIRS = new Set([
  "node_modules", ".git", ".hg", ".svn", "dist", "build", "out", ".next", ".nuxt", ".turbo", ".cache",
  "coverage", "__pycache__", ".venv", "venv", "env", ".tox", ".mypy_cache", ".pytest_cache", "target",
  ".idea", ".vscode", "vendor", "site-packages", ".gradle", "bin", "obj",
]);

const TEXT_EXT = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".ipynb", ".java", ".kt", ".go", ".rs", ".rb", ".cs",
  ".php", ".swift", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".txt", ".md", ".prompt", ".j2",
  ".jinja", ".env", ".sh", ".dockerfile", ".tf", ".vue", ".svelte", ".html", ".sql", ".lock", ".gradle", ".xml",
]);
const TEXT_NAMES = new Set(["Dockerfile", "Makefile", "requirements.txt", "Pipfile", "Gemfile", "go.mod", ".env.example"]);

export const MODEL_EXT = new Set([".pt", ".pth", ".bin", ".safetensors", ".gguf", ".ggml", ".onnx", ".pkl", ".pickle", ".joblib", ".h5", ".keras", ".tflite", ".ckpt", ".mlmodel"]);
export const DATA_EXT = new Set([".csv", ".parquet", ".jsonl", ".tsv", ".arrow", ".feather"]);

const MAX_FILES = 8000;
const MAX_TEXT_BYTES = 1_000_000;

/** Resolves and checks a user-supplied project path against AUDIT_ALLOWED_ROOTS. */
/** Translates a host path to its container mount using AUDIT_PATH_MAP (no-op when unmapped). */
export function mapHostPath(p: string): string {
  const norm = p.replace(/\\/g, "/");
  for (const { from, to } of config.pathMap) {
    // Windows paths are case-insensitive: D:/Code and d:/code are the same folder.
    const win = /^[A-Za-z]:\//.test(from);
    const a = win ? norm.toLowerCase() : norm;
    const b = win ? from.toLowerCase() : from;
    if (a === b || a.startsWith(b + "/")) return to + norm.slice(from.length);
  }
  return p;
}

export async function resolveProjectPath(p: string): Promise<string> {
  const mapped = mapHostPath(p);
  const abs = await realpath(path.resolve(mapped)).catch(() => {
    const hint = config.inContainer
      ? ` The server runs in Docker: mount the project (e.g. -v /host/projects:/workspace:ro) and pass the container path${config.pathMap.length ? "" : ", or set AUDIT_PATH_MAP=/host/projects=/workspace"}.`
      : "";
    throw new Error(`Project path not found: ${p}${mapped !== p ? ` (mapped to ${mapped})` : ""}.${hint}`);
  });
  const st = await stat(abs);
  if (!st.isDirectory()) throw new Error(`Project path is not a directory: ${p}`);
  const roots = config.allowedRoots.length ? config.allowedRoots : transportMode === "http" ? [process.cwd()] : [];
  if (roots.length) {
    const realRoots = await Promise.all(roots.map((r) => realpath(path.resolve(r)).catch(() => path.resolve(r))));
    const ok = realRoots.some((r) => abs === r || abs.startsWith(r + path.sep));
    if (!ok) throw new Error(`Path ${abs} is outside AUDIT_ALLOWED_ROOTS (${realRoots.join(", ")}).`);
  }
  return abs;
}

/** Checks a (possibly not-yet-existing) path is inside the allowed roots. */
export function assertWithinRoots(p: string): string {
  const abs = path.resolve(mapHostPath(p));
  const roots = config.allowedRoots.length ? config.allowedRoots : transportMode === "http" ? [process.cwd()] : [];
  if (roots.length && !roots.map((r) => path.resolve(r)).some((r) => abs === r || abs.startsWith(r + path.sep))) {
    throw new Error(`Path ${abs} is outside AUDIT_ALLOWED_ROOTS (${roots.join(", ")}).`);
  }
  return abs;
}

const SELF_PACKAGE = "aitg-audit-mcp";

export async function walkProject(
  root: string,
  opts: { excludePaths?: string[] } = {},
): Promise<{ files: SourceFile[]; truncated: boolean; skipped: string[] }> {
  const files: SourceFile[] = [];
  const skipped: string[] = [];
  const excludes = (opts.excludePaths ?? []).map((e) => e.replace(/^\.\//, "").replace(/\/+$/, ""));
  const excluded = (rel: string) => excludes.some((e) => rel === e || rel.startsWith(e + "/") || (e.startsWith("*.") && rel.endsWith(e.slice(1))));
  let truncated = false;
  async function walk(dir: string) {
    if (files.length >= MAX_FILES) {
      truncated = true;
      return;
    }
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (files.length >= MAX_FILES) {
        truncated = true;
        return;
      }
      const abs = path.join(dir, e.name);
      const relPath = path.relative(root, abs).split(path.sep).join("/");
      if (e.isSymbolicLink() || excluded(relPath)) continue;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name) || (e.name.startsWith(".") && e.name !== ".github")) continue;
        // Never audit this auditor's own sources (its detection patterns would match themselves).
        try {
          const pkg = JSON.parse(await readFile(path.join(abs, "package.json"), "utf8"));
          if (pkg?.name === SELF_PACKAGE) {
            skipped.push(relPath);
            continue;
          }
        } catch {
          /* no package.json */
        }
        await walk(abs);
        continue;
      }
      if (!e.isFile()) continue;
      const ext = path.extname(e.name).toLowerCase() || (e.name === "Dockerfile" ? ".dockerfile" : "");
      let size = 0;
      try {
        size = (await stat(abs)).size;
      } catch {
        continue;
      }
      const f: SourceFile = { rel: path.relative(root, abs).split(path.sep).join("/"), abs, ext, size };
      const isText = TEXT_EXT.has(ext) || TEXT_NAMES.has(e.name) || e.name.startsWith(".env");
      if (isText && size <= MAX_TEXT_BYTES && !e.name.endsWith(".min.js")) {
        try {
          f.content = await readFile(abs, "utf8");
        } catch {
          /* unreadable */
        }
      }
      files.push(f);
    }
  }
  await walk(root);
  return { files, truncated, skipped };
}

export function lineOf(content: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index && i < content.length; i++) if (content.charCodeAt(i) === 10) n++;
  return n;
}

export function snippet(content: string, index: number, max = 160): string {
  const start = content.lastIndexOf("\n", index) + 1;
  let end = content.indexOf("\n", index);
  if (end < 0) end = content.length;
  const line = content.slice(start, end).trim();
  return line.length > max ? line.slice(0, max - 3) + "..." : line;
}

/** True if the match sits on a comment line (pattern docs, commented-out code). */
export function onCommentLine(content: string, index: number): boolean {
  const start = content.lastIndexOf("\n", index) + 1;
  return /^\s*(\/\/|#|\*|\/\*|<!--|--)/.test(content.slice(start, index + 1));
}

export const isCodeFile = (f: SourceFile) =>
  [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".java", ".kt", ".go", ".rs", ".rb", ".cs", ".php", ".vue", ".svelte", ".ipynb"].includes(f.ext);
export const isTestFile = (f: SourceFile) => /(^|\/)(tests?|__tests__|spec)\/|\.(test|spec)\.[jt]sx?$|_test\.py$|test_[^/]*\.py$/.test(f.rel);
