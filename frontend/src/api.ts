import type {
  AuditItem,
  CdnSnapshot,
  CompareResult,
  Dashboard,
  DnsDetail,
  DnsSummaryItem,
  DomainSnapshot,
  EmailSnapshot,
  Health,
  IpSnapshot,
  Meta,
  NewScanPayload,
  OpenPortSnapshot,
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

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let resp: Response;
  try {
    resp = await fetch(path, {
      method,
      headers: body !== undefined ? { "Content-Type": "application/json" } : { Accept: "application/json" },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, "network_error", "Cannot reach the ReconX backend.");
  }
  const text = await resp.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!resp.ok) {
    const detail = (data as { detail?: unknown } | null)?.detail;
    let code = "http_error";
    let message = `HTTP ${resp.status}`;
    if (typeof detail === "string") {
      message = detail;
    } else if (detail && typeof detail === "object") {
      const d = detail as { code?: string; message?: string };
      if (d.code) code = d.code;
      if (d.message) message = d.message;
    }
    throw new ApiError(resp.status, code, message);
  }
  return data as T;
}

export const api = {
  health: () => request<Health>("GET", "/api/health"),
  meta: () => request<Meta>("GET", "/api/meta"),
  dashboard: () => request<Dashboard>("GET", "/api/dashboard"),

  scans: (limit = 20, offset = 0) =>
    request<ScanList>("GET", `/api/scans?limit=${limit}&offset=${offset}`),
  scan: (id: number) => request<Scan>("GET", `/api/scans/${id}`),
  createScan: (payload: NewScanPayload) => request<Scan>("POST", "/api/scans", payload),
  cancelScan: (id: number) => request<Scan>("POST", `/api/scans/${id}/cancel`),
  scanLog: (id: number, limit = 300) => request<{ items: ScanLog[] }>("GET", `/api/scans/${id}/log?limit=${limit}`),
  scanResults: (id: number) => request<ScanResults>("GET", `/api/scans/${id}/results`),
  scanGraph: (id: number) => request<ScanGraph>("GET", `/api/scans/${id}/graph`),

  settings: () => request<{ items: SettingItem[] }>("GET", "/api/settings"),
  updateSettings: (updates: Record<string, unknown>) =>
    request<{ items: SettingItem[]; updated: string[] }>("PUT", "/api/settings", { updates }),
  audit: (limit = 20) => request<{ items: AuditItem[] }>("GET", `/api/audit?limit=${limit}`),

  reports: () => request<{ items: ReportGroup[]; reports_dir: string }>("GET", "/api/reports"),
  generateReport: (scanId: number, formats?: string[] | null) =>
    request<ReportGenerateResult>("POST", `/api/scans/${scanId}/reports`,
      formats && formats.length > 0 ? { formats } : {}),
  compareScans: (baseId: number, otherId: number) =>
    request<CompareResult>("GET", `/api/scans/${baseId}/compare/${otherId}`),

  intelDomain: () => request<{ items: DomainSnapshot[] }>("GET", "/api/intel/domain"),
  intelDns: () => request<{ items: DnsSummaryItem[] }>("GET", "/api/intel/dns"),
  intelDnsScan: (scanId: number) => request<DnsDetail>("GET", `/api/intel/dns/${scanId}`),
  intelSubdomains: () => request<{ items: SubdomainSnapshot[] }>("GET", "/api/intel/subdomains"),
  intelIp: () => request<{ items: IpSnapshot[] }>("GET", "/api/intel/ip"),
  intelWaf: () => request<{ items: WafSnapshot[] }>("GET", "/api/intel/waf"),
  intelCdn: () => request<{ items: CdnSnapshot[] }>("GET", "/api/intel/cdn"),
  intelSecurityHeaders: () => request<{ items: SecurityHeaderSnapshot[] }>("GET", "/api/intel/security-headers"),
  intelTechnology: () => request<{ items: TechnologySnapshot[] }>("GET", "/api/intel/technology"),
  intelTls: () => request<{ items: TlsSnapshot[] }>("GET", "/api/intel/tls"),
  intelEmail: () => request<{ items: EmailSnapshot[] }>("GET", "/api/intel/email"),
  intelPorts: () => request<{ items: OpenPortSnapshot[] }>("GET", "/api/intel/ports"),
  intelRelated: () => request<{ items: RelatedAssetSnapshot[] }>("GET", "/api/intel/related"),
};
