import { randomBytes } from "node:crypto";

/**
 * Background jobs for long-running audits. MCP clients cap how long a single tool call may
 * run (Codex defaults to 300 s, other clients vary), while a dynamic audit can take many minutes.
 * Long tools therefore return a job id at once; clients poll audit_status.
 */

export type JobStatus = "running" | "succeeded" | "failed";

export interface Job {
  id: string;
  kind: string;
  auditId: string;
  status: JobStatus;
  progress: { done: number; total: number; message: string };
  startedAt: string;
  finishedAt?: string;
  result?: unknown;
  error?: string;
}

export type ProgressFn = (done: number, total: number, message: string) => void | Promise<void>;

const jobs = new Map<string, Job>();
const waiters = new Map<string, (() => void)[]>();
const MAX_JOBS = 200;

export function startJob(kind: string, auditId: string, run: (progress: ProgressFn) => Promise<unknown>): Job {
  const job: Job = {
    id: `job_${randomBytes(6).toString("hex")}`,
    kind,
    auditId,
    status: "running",
    progress: { done: 0, total: 0, message: "starting" },
    startedAt: new Date().toISOString(),
  };
  jobs.set(job.id, job);
  // Keep memory bounded: drop the oldest finished jobs.
  if (jobs.size > MAX_JOBS) {
    for (const [id, j] of jobs) {
      if (jobs.size <= MAX_JOBS) break;
      if (j.status !== "running") jobs.delete(id);
    }
  }
  const progress: ProgressFn = (done, total, message) => {
    job.progress = { done, total, message };
  };
  run(progress)
    .then((result) => {
      job.status = "succeeded";
      job.result = result;
    })
    .catch((e: unknown) => {
      job.status = "failed";
      job.error = (e as Error)?.message ?? String(e);
    })
    .finally(() => {
      job.finishedAt = new Date().toISOString();
      for (const w of waiters.get(job.id) ?? []) w();
      waiters.delete(job.id);
    });
  return job;
}

export function getJob(id: string): Job | undefined {
  return jobs.get(id);
}

export function latestJobForAudit(auditId: string): Job | undefined {
  let found: Job | undefined;
  for (const j of jobs.values()) if (j.auditId === auditId) found = j;
  return found;
}

/** Resolves when the job finishes or after `ms`, whichever comes first. */
export function waitForJob(job: Job, ms: number): Promise<void> {
  if (job.status !== "running" || ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    const list = waiters.get(job.id) ?? [];
    list.push(() => {
      clearTimeout(timer);
      resolve();
    });
    waiters.set(job.id, list);
  });
}
