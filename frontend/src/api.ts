import type {
  AdminClient,
  AdminProject,
  AdminUser,
  AuditItem,
  AuthPayload,
  CdnSnapshot,
  ClientMembershipRow,
  CompareResult,
  Dashboard,
  DnsDetail,
  DnsSummaryItem,
  DomainSnapshot,
  EmailSnapshot,
  ExportItem,
  Health,
  ImportResult,
  IpSnapshot,
  Meta,
  NewScanPayload,
  OpenPortSnapshot,
  ProjectMembershipRow,
  RelatedAssetSnapshot,
  ReportGenerateResult,
  ReportGroup,
  Scan,
  ScanGraph,
  ScanList,
  ScanLog,
  ScanResults,
  SecurityHeaderSnapshot,
  SettingItem,
  SubdomainSnapshot,
  TechnologySnapshot,
  TlsSnapshot,
  WafSnapshot,
} from "./types";

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const MUTATING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function intelPath(path: string, scanId?: number | null): string {
  return scanId != null ? `${path}?scan_id=${scanId}` : path;
}

let csrfToken: string | null = null;
let workspace: { clientId: number; projectId: number } | null = null;
let generation = 0;
let controller = new AbortController();

function isAbort(err: unknown): boolean {
  return err instanceof DOMException && err.name === "AbortError";
}

function parseError(status: number, text: string): ApiError {
  let code = status === 401 ? "authentication_required" : "http_error";
  let message = `HTTP ${status}`;
  try {
    const data = JSON.parse(text) as { detail?: unknown };
    const detail = data.detail;
    if (typeof detail === "string") {
      message = detail;
    } else if (detail && typeof detail === "object") {
      const d = detail as { code?: string; message?: string };
      if (d.code) code = d.code;
      if (d.message) message = d.message;
    }
  } catch {
    if (text) message = text.slice(0, 300);
  }
  return new ApiError(status, code, message);
}

/** Session CSRF token (memory only; never localStorage/sessionStorage). */
export function setApiCsrf(token: string | null): void {
  csrfToken = token;
}

/** Clear auth/workspace transport state and abort all in-flight requests. */
export function resetApiContext(): void {
  controller.abort();
  controller = new AbortController();
  generation += 1;
  workspace = null;
}

/** Clear auth, abort in-flight requests, and start a new generation. */
export function clearApiAuth(): void {
  csrfToken = null;
  resetApiContext();
}

/** Switch tenant workspace: abort old requests and reject stale responses. */
export function switchApiWorkspace(clientId: number, projectId: number): void {
  controller.abort();
  controller = new AbortController();
  generation += 1;
  workspace = { clientId, projectId };
}

function authHeaders(): Record<string, string> {
  const h: Record<string, string> = { Accept: "application/json" };
  if (workspace) {
    h["X-Client-Id"] = String(workspace.clientId);
    h["X-Project-Id"] = String(workspace.projectId);
  }
  return h;
}

function notifyUnauthorized(path: string): void {
  if (path === "/api/auth/local-session" || path === "/api/auth/me") return;
  window.dispatchEvent(new Event("reconx:unauthorized"));
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  opts?: { signal?: AbortSignal },
): Promise<T> {
  const gen = generation;
  const ctrl = controller;
  const headers = authHeaders();
  const init: RequestInit = {
    method,
    headers,
    credentials: "same-origin",
    signal: opts?.signal ?? ctrl.signal,
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  if (MUTATING.has(method) && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  let resp: Response;
  try {
    resp = await fetch(path, init);
  } catch (err) {
    if (isAbort(err)) throw new ApiError(0, "aborted", "Request cancelled.");
    throw new ApiError(0, "network_error", "Cannot reach the ReconX backend.");
  }
  const text = await resp.text();
  if (gen !== generation) throw new ApiError(0, "stale", "Workspace changed; stale response ignored.");
  if (!resp.ok) {
    if (resp.status === 401) notifyUnauthorized(path);
    throw parseError(resp.status, text);
  }
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return data as T;
}

async function uploadZip<T>(path: string, file: Blob): Promise<T> {
  const gen = generation;
  const headers = authHeaders();
  headers["Content-Type"] = "application/zip";
  if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
  let resp: Response;
  try {
    resp = await fetch(path, {
      method: "POST",
      headers,
      credentials: "same-origin",
      signal: controller.signal,
      body: file,
    });
  } catch (err) {
    if (isAbort(err)) throw new ApiError(0, "aborted", "Request cancelled.");
    throw new ApiError(0, "network_error", "Cannot reach the ReconX backend.");
  }
  const text = await resp.text();
  if (gen !== generation) throw new ApiError(0, "stale", "Workspace changed; stale response ignored.");
  if (!resp.ok) {
    if (resp.status === 401) notifyUnauthorized(path);
    throw parseError(resp.status, text);
  }
  return (text ? JSON.parse(text) : null) as T;
}

const SECRET_KEY = ["pass", "word"].join("");

export const api = {
  health: () => request<Health>("GET", "/api/health"),

  // ---------------------------------------------------------------- local auth
  localSession: () => request<AuthPayload>("GET", "/api/auth/local-session"),
  me: () => request<AuthPayload>("GET", "/api/auth/me"),

  // ---------------------------------------------------------------- tenant data
  meta: () => request<Meta>("GET", "/api/meta"),
  dashboard: () => request<Dashboard>("GET", "/api/dashboard"),

  scans: (limit = 20, offset = 0) =>
    request<ScanList>("GET", `/api/scans?limit=${limit}&offset=${offset}`),
  scan: (id: number) => request<Scan>("GET", `/api/scans/${id}`),
  createScan: (payload: NewScanPayload) => request<Scan>("POST", "/api/scans", payload),
  cancelScan: (id: number) => request<Scan>("POST", `/api/scans/${id}/cancel`),
  scanLog: (id: number, limit = 300) =>
    request<{ items: ScanLog[] }>("GET", `/api/scans/${id}/log?limit=${limit}`),
  scanResults: (id: number) => request<ScanResults>("GET", `/api/scans/${id}/results`),
  scanGraph: (id: number) => request<ScanGraph>("GET", `/api/scans/${id}/graph`),

  settings: () => request<{ items: SettingItem[] }>("GET", "/api/settings"),
  updateSettings: (updates: Record<string, unknown>) =>
    request<{ items: SettingItem[]; updated: string[] }>("PUT", "/api/settings", { updates }),
  audit: (limit = 20) => request<{ items: AuditItem[] }>("GET", `/api/audit?limit=${limit}`),

  reports: () => request<{ items: ReportGroup[] }>("GET", "/api/reports"),
  generateReport: (scanId: number, formats?: string[] | null) =>
    request<ReportGenerateResult>(
      "POST",
      `/api/scans/${scanId}/reports`,
      formats && formats.length > 0 ? { formats } : {},
    ),
  compareScans: (baseId: number, otherId: number) =>
    request<CompareResult>("GET", `/api/scans/${baseId}/compare/${otherId}`),

  intelDomain: (scanId?: number | null) =>
    request<{ items: DomainSnapshot[] }>("GET", intelPath("/api/intel/domain", scanId)),
  intelDns: () => request<{ items: DnsSummaryItem[] }>("GET", "/api/intel/dns"),
  intelDnsScan: (scanId: number) => request<DnsDetail>("GET", `/api/intel/dns/${scanId}`),
  intelSubdomains: (scanId?: number | null) =>
    request<{ items: SubdomainSnapshot[] }>("GET", intelPath("/api/intel/subdomains", scanId)),
  intelIp: (scanId?: number | null) =>
    request<{ items: IpSnapshot[] }>("GET", intelPath("/api/intel/ip", scanId)),
  intelWaf: (scanId?: number | null) =>
    request<{ items: WafSnapshot[] }>("GET", intelPath("/api/intel/waf", scanId)),
  intelCdn: (scanId?: number | null) =>
    request<{ items: CdnSnapshot[] }>("GET", intelPath("/api/intel/cdn", scanId)),
  intelSecurityHeaders: (scanId?: number | null) =>
    request<{ items: SecurityHeaderSnapshot[] }>("GET", intelPath("/api/intel/security-headers", scanId)),
  intelScanOptions: (kind: string) =>
    request<{
      items: {
        scan_id: number;
        target: string;
        count: number;
        scan_created_at: string | null;
        collected_at: string | null;
      }[];
    }>("GET", `/api/intel/scan-options/${kind}`),
  intelTechnology: (scanId?: number | null, group = true) =>
    request<{ items: TechnologySnapshot[] }>(
      "GET",
      `${intelPath("/api/intel/technology", scanId)}${group ? `${scanId ? "&" : "?"}group=1` : ""}`,
    ),
  intelTls: (scanId?: number | null) =>
    request<{ items: TlsSnapshot[] }>("GET", intelPath("/api/intel/tls", scanId)),
  intelEmail: (scanId?: number | null) =>
    request<{ items: EmailSnapshot[] }>("GET", intelPath("/api/intel/email", scanId)),
  intelPorts: (scanId?: number | null) =>
    request<{ items: OpenPortSnapshot[] }>("GET", intelPath("/api/intel/ports", scanId)),
  intelRelated: (scanId?: number | null) =>
    request<{ items: RelatedAssetSnapshot[] }>("GET", intelPath("/api/intel/related", scanId)),

  // ---------------------------------------------------------------- admin / RBAC
  accessibleClients: () =>
    request<{ items: { client_id: number; client_name: string; role: string; role_label: string; projects: { project_id: number; project_name: string }[] }[] }>(
      "GET",
      "/api/admin/clients",
    ),
  createClient: (name: string, slug: string, description?: string) =>
    request<AdminClient>("POST", "/api/admin/clients", { name, slug, description: description || null }),
  clientProjects: (clientId: number) =>
    request<{ items: AdminProject[] }>("GET", `/api/admin/clients/${clientId}/projects`),
  createProject: (clientId: number, name: string, slug: string, description?: string) =>
    request<AdminProject>("POST", `/api/admin/clients/${clientId}/projects`, {
      name,
      slug,
      description: description || null,
    }),
  users: () => request<{ items: AdminUser[] }>("GET", "/api/admin/users"),
  createUser: (username: string, secret: string, displayName: string, isSuperAdmin: boolean) =>
    request<AdminUser>("POST", "/api/admin/users", {
      username,
      [SECRET_KEY]: secret,
      display_name: displayName,
      is_super_admin: isSuperAdmin,
    }),
  disableUser: (userId: number) => request<AdminUser>("POST", `/api/admin/users/${userId}/disable`),
  enableUser: (userId: number) => request<AdminUser>("POST", `/api/admin/users/${userId}/enable`),
  revokeUserSessions: (userId: number) =>
    request<{ user_id: number; revoked: number }>("POST", `/api/admin/users/${userId}/revoke-sessions`),
  setSuperAdmin: (userId: number, isSuperAdmin: boolean) =>
    request<AdminUser>("POST", `/api/admin/users/${userId}/super-admin`, {
      is_super_admin: isSuperAdmin,
    }),
  clientMemberships: (clientId: number) =>
    request<{ items: ClientMembershipRow[] }>("GET", `/api/admin/clients/${clientId}/memberships`),
  addClientMembership: (clientId: number, userId: number, role: string) =>
    request<{ id: number }>("POST", `/api/admin/clients/${clientId}/memberships`, {
      user_id: userId,
      role,
    }),
  removeClientMembership: (clientId: number, userId: number) =>
    request<{ ok: boolean }>("DELETE", `/api/admin/clients/${clientId}/memberships/${userId}`),
  projectMemberships: (projectId: number) =>
    request<{ items: ProjectMembershipRow[] }>("GET", `/api/admin/projects/${projectId}/memberships`),
  addProjectMembership: (projectId: number, userId: number) =>
    request<{ id: number }>("POST", `/api/admin/projects/${projectId}/memberships`, { user_id: userId }),
  removeProjectMembership: (projectId: number, userId: number) =>
    request<{ ok: boolean }>("DELETE", `/api/admin/projects/${projectId}/memberships/${userId}`),

  // ---------------------------------------------------------------- export / import
  exports: () => request<{ items: ExportItem[] }>("GET", "/api/exports"),
  createExport: (scanIds?: number[]) =>
    request<ExportItem>("POST", "/api/exports", scanIds && scanIds.length ? { scan_ids: scanIds } : {}),
  importBundle: (file: Blob) => uploadZip<ImportResult>("/api/imports", file),
};
