import { apiBaseUrl } from "./health.ts";

export interface Target {
  id: number;
  name: string;
  base_url: string;
  description: string;
  target_type: "external" | "lab";
  is_local: boolean;
  created_at: string;
}

export interface Scan {
  id: number;
  target_id: number;
  kind: string;
  status: string;
  config: Record<string, unknown>;
  spec_info: Record<string, unknown>;
  error: string;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  endpoint_count: number;
  finding_count: number;
}

export interface Endpoint {
  id?: number;
  scan_id?: number;
  target_id?: number;
  method: string;
  path: string;
  operation_id: string;
  summary: string;
  description?: string;
  parameters: unknown[];
  request_body: Record<string, unknown>;
  requires_auth: boolean;
  source?: string;
}

export interface Finding {
  id: string;
  scan_id: number;
  endpoint_id: number | null;
  fingerprint: string;
  title: string;
  category: string;
  owasp: string;
  severity: "critical" | "high" | "medium" | "low" | "info" | string;
  confidence: string;
  status: string;
  evidence: Record<string, unknown>;
  explanation: string;
  impact: string;
  remediation: string;
  check_id: string;
  created_at: string;
  endpoint: { method: string; path: string } | null;
}

export interface DashboardSummary {
  targets: number;
  scans: number;
  endpoints: number;
  findings_total: number;
  findings_by_severity: Record<string, number>;
  recent_scans: { id: number; target_id: number; kind: string; status: string; created_at: string | null }[];
  recent_findings: {
    id: string; scan_id: number; title: string; severity: string;
    confidence: string; status: string; created_at: string | null;
  }[];
}

export interface ReportMeta {
  id: number;
  scan_id: number;
  format: string;
  created_at: string;
  size_bytes: number;
}

export interface LabInfo {
  description: string;
  base_url: string;
  start_command: string;
  openapi_url: string;
  vulnerable_prefix: string;
  secure_prefix: string;
  docs: string;
  warning: string;
}

export interface ScanCompare {
  previous_scan_id: number;
  current_scan_id: number;
  new_findings: Finding[];
  resolved_findings: Finding[];
  persistent_findings: Finding[];
  previous_severity: Record<string, number>;
  current_severity: Record<string, number>;
  previous_total: number;
  current_total: number;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${apiBaseUrl()}/api${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (typeof body?.detail === "string") detail = body.detail;
      else if (Array.isArray(body?.detail)) detail = body.detail.map((d: { msg?: string }) => d.msg).join("; ");
    } catch {
      /* non-JSON error */
    }
    throw new ApiError(res.status, detail);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

const get = <T>(path: string) => request<T>(path);
const post = <T>(path: string, body?: unknown) =>
  request<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });
const patch = <T>(path: string, body: unknown) =>
  request<T>(path, { method: "PATCH", body: JSON.stringify(body) });
const del = <T>(path: string) => request<T>(path, { method: "DELETE" });

export const api = {
  targets: {
    list: () => get<Target[]>("/targets"),
    create: (body: { name: string; base_url: string; description?: string; target_type?: string }) =>
      post<Target>("/targets", body),
    remove: (id: number) => del<void>(`/targets/${id}`),
    importSpec: (id: number, body: { content?: string; spec_url?: string; name?: string }) =>
      post<{ scan_id: number; endpoints_discovered: number; spec: Record<string, string> }>(
        `/targets/${id}/specs`, body),
    endpoints: (id: number) => get<Endpoint[]>(`/targets/${id}/endpoints`),
  },
  scans: {
    list: (targetId?: number) =>
      get<Scan[]>(`/scans${targetId ? `?target_id=${targetId}` : ""}`),
    create: (body: {
      target_id: number;
      config?: {
        dynamic_testing?: boolean;
        authorized_external?: boolean;
        test_accounts?: Record<string, string>;
        auth_token?: string;
      };
    }) => post<Scan>("/scans", body),
    get: (id: number) => get<Scan>(`/scans/${id}`),
    findings: (id: number, severity?: string) =>
      get<Finding[]>(`/scans/${id}/findings${severity ? `?severity=${severity}` : ""}`),
    compare: (id: number, otherId: number) =>
      get<ScanCompare>(`/scans/${id}/compare/${otherId}`),
    reports: (id: number) => get<ReportMeta[]>(`/scans/${id}/reports`),
    generateReport: (id: number, format: "json" | "html" | "pdf") =>
      post<ReportMeta>(`/scans/${id}/reports`, { format }),
  },
  findings: {
    list: (params?: { scan_id?: number; severity?: string; status?: string }) => {
      const q = new URLSearchParams();
      if (params?.scan_id) q.set("scan_id", String(params.scan_id));
      if (params?.severity) q.set("severity", params.severity);
      if (params?.status) q.set("status", params.status);
      const suffix = q.toString() ? `?${q}` : "";
      return get<Finding[]>(`/findings${suffix}`);
    },
    updateStatus: (id: string, status: string) =>
      patch<Finding>(`/findings/${id}`, { status }),
  },
  dashboard: {
    summary: () => get<DashboardSummary>("/dashboard/summary"),
  },
  lab: {
    info: () => get<LabInfo>("/lab/info"),
  },
  reportUrl: (id: number) => `${apiBaseUrl()}/api/reports/${id}/download`,
};
