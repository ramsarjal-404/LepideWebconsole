import { api, problemOf, type Problem } from '../../../shared/api/client';

/**
 * Requests of the data source screens. Several of these endpoints answer with documents the OpenAPI description leaves untyped (they are
 * built as JSON on the server), so their shapes are written here from core-collection.md §4.1 to §4.3 and checked by the screens' tests.
 */

export class ProblemError extends Error {
  constructor(readonly problem: Problem) {
    super(problem.detail ?? `Request failed (${problem.status})`);
  }
}

type Answer = { data?: unknown; error?: unknown; response: Response };

/** The body of a successful answer, or a ProblemError. */
export async function call<T>(request: Promise<Answer>): Promise<T> {
  const { data, error, response } = await request;
  if (!response.ok) {
    throw new ProblemError(problemOf(error, response));
  }

  return data as T;
}

// openapi-fetch types each path; the screens name paths as strings and keep the shapes below.
type Loose = {
  GET: (path: string, init?: object) => Promise<Answer>;
  POST: (path: string, init?: object) => Promise<Answer>;
  PUT: (path: string, init?: object) => Promise<Answer>;
  PATCH: (path: string, init?: object) => Promise<Answer>;
  DELETE: (path: string, init?: object) => Promise<Answer>;
};
const loose = api as unknown as Loose;

export const get = <T>(path: string, query?: Record<string, string | number | undefined>) =>
  call<T>(loose.GET(path, query ? { params: { query } } : undefined));
export const post = <T>(path: string, body?: unknown, headers?: Record<string, string>) => call<T>(loose.POST(path, { body: body ?? {}, headers }));
export const put = <T>(path: string, body: unknown) => call<T>(loose.PUT(path, { body }));
export const patch = <T>(path: string, body: unknown) => call<T>(loose.PATCH(path, { body }));
/** Fetches a file and saves it under the given name, so a refusal is a message in the console and not a page of JSON. */
export async function download(path: string, fileName: string) {
  const blob = await call<Blob>(loose.GET(path, { parseAs: 'blob' }));
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = fileName;
  link.click();
  URL.revokeObjectURL(link.href);
}
export const del = (path: string) => call<void>(loose.DELETE(path));

// ---- data sources ----

export type KindSummary = { kind: string; available: boolean; licensed: boolean; configured: number; failed: number; degraded: number };

export type AgentStatus = 'not_installed' | 'enrolling' | 'installed' | 'offline' | 'updating' | 'update_failed';
export type AuditingStatus = 'configuring' | 'running' | 'degraded' | 'failed' | 'stopped';

export type FileServerSource = {
  id: string;
  kind: 'windows_file_server';
  name: string;
  status: string;
  statusDetail: string | null;
  collector: { id: string; name: string; status: string } | null;
  lastEventAt: string | null;
  lastBatchAt: string | null;
  version: number;
  fileServer: {
    host: string;
    mode: 'local' | 'remote';
    domainOrWorkgroup: string | null;
    agentStatus: AgentStatus;
    agentStatusDetail: string | null;
    auditingStatus: AuditingStatus;
    nativeAuditing: 'enabled' | 'not_enabled' | 'unknown';
    nativeAuditingDetail: { sharesWithoutAuditing?: string[] } | null;
    policy: { id: string; name: string };
    osVersion: string | null;
    agentVersion: string | null;
    account: string | null;
    shareCount: number;
    enrolmentTokenExpiresAt: string | null;
  };
};

export type DataSourceItem = { id: string; kind: string; name: string; fileServer?: FileServerSource['fileServer'] | null; activeDirectory?: { dnsName: string } | null };

export type Health = {
  status: string;
  statusDetail: string | null;
  lastEventAt: string | null;
  lastBatchAt: string | null;
  counts24h: { read?: number; droppedFixed?: number; droppedByPolicy?: number; reportedAt?: string } | null;
  openEvents: { id: string; kind: string; severity: string; detail: string | null; raisedAt: string }[];
  lastScans: { kind: string; status: string; startedAt: string | null; finishedAt: string | null; counts: Record<string, number> | null }[];
};

export type Share = { name: string; path: string; localPath: string | null };

export type Collector = { id: string; name: string; status: string; isCentral: boolean; capabilities: string[]; version: string | null; latestVersion: string };

export type BulkResult = { id: string; status: 'succeeded' | 'failed'; error: string | null; detail?: string | null };

export type Job = { id: string; status: 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled'; result: unknown; error: (Problem & { title?: string }) | null };

export type ConnectionTest = { passed: boolean; checks: { name?: string; status: 'passed' | 'failed' | 'warning' | 'skipped'; field?: string; message: string }[] };

export type EnrolmentToken = { id: string; collectorId: string; token: string; expiresAt: string; installerUrl: string; installerFileName: string; installCommand: string };

export const list = <T>(path: string, query?: Record<string, string | number | undefined>) => get<{ items: T[]; total: number }>(path, query).then((l) => l.items);

export const fileServers = () => list<FileServerSource>('/api/v1/data-sources', { 'filter[kind]': 'windows_file_server' });

/** Polls a job every second until it ends or `seconds` pass (screen §2.4: "job polled every second"). */
export async function waitForJob(jobId: string, seconds = 120, sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))): Promise<Job> {
  for (let i = 0; i < seconds; i++) {
    const job = await get<Job>(`/api/v1/jobs/${jobId}`);
    if (job.status === 'succeeded' || job.status === 'failed' || job.status === 'cancelled') {
      return job;
    }

    await sleep(1000);
  }

  throw new ProblemError({ status: 504, code: 'job.timeout', detail: 'The job did not finish in time.' });
}

/** Starts a job and waits for it; a failed job becomes a ProblemError carrying its problem. */
export async function runJob(start: Promise<{ jobId: string }>): Promise<unknown> {
  const { jobId } = await start;
  const job = await waitForJob(jobId);
  if (job.status !== 'succeeded') {
    throw new ProblemError({ status: job.error?.status ?? 500, code: job.error?.code, detail: job.error?.detail, errors: job.error?.errors });
  }

  return job.result;
}

// ---- file auditing ----

export type RulePolicy = { id: string; name: string };
export type Rule = {
  id: string;
  name: string;
  builtIn: boolean;
  enabled: boolean;
  action: 'include' | 'exclude';
  paths: string[];
  fileTypes: string[];
  operations: string[];
  processes: string[];
  usersMode: 'all' | 'selected';
  userGroups: { id: string; name: string }[];
  policy: RulePolicy;
  summary: string;
  version: number;
};

export type Policy = {
  id: string;
  name: string;
  description: string | null;
  builtIn: boolean;
  ruleCount: number;
  fileServers: { id: string; name: string }[];
  version: number;
};

export type Member = {
  identityId: string;
  name: string;
  displayName: string | null;
  account: string;
  origin: string;
  userType: 'domain_user' | 'domain_group' | 'local_user' | 'local_group';
  deleted: boolean;
};

export type UserGroup = { id: string; name: string; description: string | null; usedByRules: { id: string; name: string }[]; members: Member[]; version: number };

export type Identity = { id: string; dataSourceId: string | null; kind: string; name: string; displayName: string | null; deleted: boolean };

export type ConnectionInfo = { serverAddress: string | null; host: string | null; port: number | null; direction: string; security: string; serverCertificateNotAfter: string };

export type CollectorSettings = { bufferLimitGb: number; autoUpdate: boolean };
