export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface AuthUser {
  id: number;
  username: string;
  display_name: string;
  is_super_admin: boolean;
}

export interface WorkspaceProject {
  project_id: number;
  project_name: string;
}

export interface WorkspaceClient {
  client_id: number;
  client_name: string;
  role: string;
  role_label: string;
  projects: WorkspaceProject[];
}

export interface AuthPayload {
  user: AuthUser;
  csrf_token: string;
  workspaces: { clients: WorkspaceClient[] };
}

export interface AuthStatus {
  needs_setup: boolean;
  csrf_token: string;
}

export interface AdminUser {
  id: number;
  username: string;
  display_name: string;
  is_super_admin: boolean;
  is_active: boolean;
  is_system: boolean;
  last_login_at: string | null;
  created_at: string | null;
}

export interface AdminClient {
  id: number;
  name: string;
  slug: string;
  description: string | null;
  is_legacy: boolean;
  created_at: string | null;
}

export interface AdminProject {
  id: number;
  client_id: number;
  name: string;
  slug: string;
  description: string | null;
  is_legacy: boolean;
  created_at: string | null;
}

export interface ClientMembershipRow {
  id: number;
  user_id: number;
  username: string | null;
  display_name: string | null;
  role: string;
  role_label: string;
  created_at: string | null;
}

export interface ProjectMembershipRow {
  id: number;
  user_id: number;
  username: string | null;
  display_name: string | null;
  client_role: string | null;
  created_at: string | null;
}

export interface ExportItem {
  id: number;
  client_id: number;
  project_id: number;
  scan_ids: number[];
  filename: string;
  format: string;
  size_bytes: number;
  sha256: string;
  created_at: string | null;
  download_url: string;
}

export interface ImportResult {
  imported: boolean;
  source_client_id: number;
  source_project_id: number;
  client_id: number;
  project_id: number;
  scan_ids: number[];
  original_scan_ids: number[];
  rows: number;
  imported_at: string;
}

export interface ScanModule {
  id: number;
  name: string;
  title: string;
  activity: string;
  order_index: number;
  status: string;
  created_at?: string | null;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
  summary: string | null;
  error: string | null;
  counts: Record<string, number>;
  details: Record<string, unknown> | null;
}

export interface ScanLog {
  id: number;
  ts: string | null;
  module: string | null;
  level: string;
  message: string;
}

export interface Scan {
  id: number;
  target: string;
  target_kind: string;
  profile: string;
  mode: "passive" | "active";
  status: ScanStatus;
  authorized: boolean;
  scope_note: string | null;
  requested_by: string;
  cancel_requested: boolean;
  error: string | null;
  options: {
    unavailable_modules?: string[];
    filtered_modules?: string[];
    target_flags?: string[];
    requested_modules?: string[];
    [k: string]: unknown;
  };
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
  progress: { total: number; done: number; percent: number };
  modules?: ScanModule[];
  logs?: ScanLog[];
}

export interface ScanList {
  items: Scan[];
  total: number;
  limit: number;
  offset: number;
}

export interface Profile {
  id: string;
  title: string;
  description: string;
  default_mode: "passive" | "active";
  icon: string;
  modules: string[];
  unavailable: string[];
  filtered_in_passive: string[];
}

export interface ModuleInfo {
  name: string;
  title: string;
  description: string;
  activity: string;
  phase: number;
  needs_authorization: boolean;
}

export interface ToolInfo {
  name: string;
  binary: string;
  phase: number;
  purpose: string;
  kind: string;
  available: boolean;
  path: string | null;
  version: string | null;
  note: string;
  install_hint: string;
}

export interface Meta {
  app: string;
  version: string;
  phase: number;
  profiles: Profile[];
  modules: ModuleInfo[];
  tools: ToolInfo[];
}

export interface Health {
  status: string;
  app: string;
  version: string;
  phase: number;
  instance_id: string;
  pid: number;
  started_at: string | null;
  uptime_s: number;
  db: { ok: boolean; revision: string | null; head: string | null; target: string };
  orchestrator: { active_scans: number };
}

export interface DashboardStats {
  total_scans: number;
  scans_running: number;
  domains_analyzed: number;
  ip_addresses: number;
  subdomains: number;
  live_hosts: number;
  waf_providers: number;
  cdn_providers: number;
  technologies: number;
  tls_hosts: number;
  email_domains: number;
  email_dmarc_missing: number;
  open_ports: number;
  related_assets: number;
  findings: number;
  dns_records: number;
}

export interface LatestDomain {
  name: string;
  registrar: string | null;
  expiration_date: string | null;
  scan_id: number;
  fetched_at: string | null;
}

export interface RecentScan {
  id: number;
  target: string;
  target_kind: string;
  profile: string;
  mode: string;
  status: ScanStatus;
  created_at: string;
  finished_at: string | null;
  modules_total: number;
  modules_done: number;
  modules_failed: number;
  progress_percent: number;
}

export interface Dashboard {
  version: string;
  phase: number;
  stats: DashboardStats;
  recent_scans: RecentScan[];
  latest_domains: LatestDomain[];
  latest_subdomains: { hostname: string; dns_status: string | null; scan_id: number; last_seen_at: string | null }[];
  latest_ip_addresses: { ip: string; asn: string | null; asn_org: string | null; country: string | null; scan_id: number; collected_at: string | null }[];
  activity: { date: string; scans: number; completed: number }[];
}

export interface SettingItem {
  key: string;
  value: unknown;
  is_secret: boolean;
  is_set: boolean;
  label: string;
  help: string;
  group: string;
  type: "int" | "str" | "list_str";
  choices: string[];
  min: number | null;
  max: number | null;
}

export interface AuditItem {
  id: number;
  ts: string | null;
  actor: string;
  action: string;
  object_type: string | null;
  object_id: string | null;
  detail: Record<string, unknown> | null;
  client: string | null;
  user_id?: number | null;
  client_id?: number | null;
  project_id?: number | null;
  outcome?: string | null;
}

export interface EvidenceRow {
  id: number;
  module: string | null;
  kind: string;
  source: string | null;
  source_url: string | null;
  note: string | null;
  payload_json: unknown;
  collected_at: string | null;
}

export interface FindingRow {
  id: number;
  module: string;
  title: string;
  description: string | null;
  severity: string;
  category: string | null;
  classification: string;
  confidence: string;
  evidence_id: number | null;
}

export interface ScanDomainResult {
  id: number;
  scan_id: number;
  name: string;
  registrar: string | null;
  registrar_iana_id: string | null;
  registrar_url: string | null;
  created_date: string | null;
  updated_date: string | null;
  expiration_date: string | null;
  statuses: string[];
  nameservers: string[];
  dnssec: boolean | null;
  redacted: boolean;
  source_url: string | null;
  fetched_at: string | null;
}

export interface SubdomainRow {
  id: number;
  scan_id: number;
  hostname: string;
  discovery_sources: string[];
  dns_status: string | null;
  ip_addresses: string[];
  cname: string[];
  is_wildcard: boolean;
  first_seen_at: string | null;
  last_seen_at: string | null;
  resolved_at: string | null;
  evidence: Record<string, unknown>;
}

export interface IpRow {
  id: number;
  scan_id: number;
  ip: string;
  version: number | null;
  is_global: boolean | null;
  ptr: string | null;
  asn: string | null;
  asn_org: string | null;
  isp: string | null;
  prefix: string | null;
  country: string | null;
  region: string | null;
  city: string | null;
  is_hosting: boolean | null;
  cloud_provider: string | null;
  sources: string[];
  collected_at: string | null;
}

export interface AsnRow {
  id: number;
  scan_id: number;
  ip: string | null;
  asn: string;
  name: string | null;
  description: string | null;
  country: string | null;
  registry: string | null;
  prefix: string | null;
  source: string | null;
  collected_at: string | null;
}

export interface HttpRedirectHop {
  url: string;
  status: number;
  location: string | null;
}

export interface HttpProbeSide {
  url: string;
  final_url: string | null;
  status: number | null;
  error: string | null;
  redirect_chain: HttpRedirectHop[];
  redirect_blocked: string | null;
  server: string | null;
  content_type: string | null;
  body_bytes: number;
  title: string | null;
  elapsed_ms: number | null;
  headers: Record<string, string>;
}

export interface HttpCookie {
  name: string;
  secure: boolean;
  httponly: boolean;
  samesite: string | null;
  domain: string | null;
  path: string | null;
}

export interface HttpSecurity {
  headers: Record<string, string | null>;
  present: string[];
  missing: string[];
  cookies: HttpCookie[];
}

export interface HttpProbeRow {
  host: string;
  https: HttpProbeSide;
  http: HttpProbeSide;
  https_available: boolean;
  http_available: boolean;
  http_redirects_to_https: boolean;
  final_status: number | null;
  uses_https: boolean;
  server: string | null;
  title: string | null;
  security: HttpSecurity | null;
  missing_security_headers: string[];
  insecure_cookies: string[];
}

export interface WafRow {
  id: number;
  scan_id: number;
  url: string;
  provider: string | null;
  detected: boolean;
  confidence: string;
  detection_method: string | null;
  source: string | null;
  evidence: Record<string, unknown>;
  collected_at: string | null;
}

export interface CdnRow {
  id: number;
  scan_id: number;
  hostname: string;
  provider: string | null;
  detected: boolean;
  confidence: string;
  cname: string | null;
  ips: string[];
  evidence: Record<string, unknown>;
  source: string | null;
  collected_at: string | null;
}

export interface SecurityHeaderRow {
  id: number;
  scan_id: number;
  hostname: string;
  url: string;
  scheme: string;
  header_name: string;
  header_label: string;
  present: boolean;
  observed_value: string | null;
  assessment: "correct" | "weak" | "missing" | "not_assessed" | "error";
  severity: "info" | "low" | "medium" | "high" | "critical";
  explanation: string;
  impact: string;
  remediation: string;
  limitation: string | null;
  evidence_id: number | null;
  source: string | null;
  collected_at: string | null;
}

export interface TechnologyRow {
  id: number;
  scan_id: number;
  url: string | null;
  name: string;
  category: string | null;
  version: string | null;
  confidence: string;
  source: string | null;
  evidence: Record<string, unknown>;
  collected_at: string | null;
}


export interface TlsProtocol {
  version: string;
  supported: boolean;
  cipher: string | null;
}

export interface TlsCertStatus {
  expired?: boolean;
  not_yet_valid?: boolean;
  expiring_soon?: boolean;
  days_left?: number | null;
  self_signed?: boolean;
}

export interface TlsEvidence {
  serial?: string | null;
  cert_version?: number | null;
  handshake_protocol?: string | null;
  handshake_cipher?: string | null;
  hsts_header?: string | null;
  hsts_status?: number | null;
  protocol_details?: (TlsProtocol & { error?: string | null })[];
  status?: TlsCertStatus;
}

export interface TlsRow {
  id: number;
  scan_id: number;
  hostname: string;
  port: number;
  subject: string | null;
  issuer: string | null;
  san: string[];
  valid_from: string | null;
  valid_until: string | null;
  signature_algorithm: string | null;
  public_key_type: string | null;
  key_bits: number | null;
  chain: { subject?: string; issuer?: string; valid_from?: string | null; valid_until?: string | null }[];
  protocols: TlsProtocol[];
  ciphers: string[];
  hsts: boolean | null;
  source: string | null;
  evidence: TlsEvidence;
  collected_at: string | null;
}

export interface MxRecord {
  preference: number;
  exchange: string;
}

export interface EmailFinding {
  title: string;
  severity: string;
  classification: string;
}

export interface SpfAnalysis {
  record: string;
  records: number;
  mechanisms: string[];
  all_qualifier: string | null;
  all: string;
  lookups: number;
  lookup_limit_exceeded: boolean;
  issues: { code: string; detail: string }[];
}

export interface DmarcAnalysis {
  record: string;
  records: number;
  tags: Record<string, string>;
  policy: string | null;
  subdomain_policy: string | null;
  pct: number | null;
  rua: string | null;
  ruf: string | null;
  adkim: string | null;
  aspf: string | null;
  issues: { code: string; detail: string }[];
}

export interface DkimRecord {
  selector: string;
  record: string;
  key_present: boolean;
  key_type: string | null;
  hash: string | null;
  flags: string | null;
}

export interface EmailRow {
  id: number;
  scan_id: number;
  domain: string;
  mx: MxRecord[];
  spf: SpfAnalysis | null;
  dmarc: DmarcAnalysis | null;
  dkim: DkimRecord[];
  dnssec: boolean | null;
  observations: { issues?: { code: string; detail: string }[]; findings?: EmailFinding[] };
  collected_at: string | null;
}

export interface OpenPortRow {
  id: number;
  scan_id: number;
  ip: string;
  port: number;
  protocol: string;
  state: string;
  service: string | null;
  product: string | null;
  version: string | null;
  banner: string | null;
  source: string | null;
  collected_at: string | null;
}

export interface RelatedAssetRow {
  id: number;
  scan_id: number;
  asset: string;
  asset_type: string | null;
  relationship_type: string | null;
  discovery_source: string | null;
  evidence: Record<string, unknown>;
  confidence: string;
  collected_at: string | null;
}

export interface ScanResults {
  scan: Scan;
  domain: ScanDomainResult | null;
  dns_records: DnsRecordRow[];
  subdomains: SubdomainRow[];
  ip_addresses: IpRow[];
  asn_information: AsnRow[];
  http_analysis: HttpProbeRow[];
  waf_detections: WafRow[];
  cdn_detections: CdnRow[];
  security_headers: SecurityHeaderRow[];
  technologies: TechnologyRow[];
  tls_certificates: TlsRow[];
  email_security: EmailRow[];
  related_assets: RelatedAssetRow[];
  open_ports: OpenPortRow[];
  findings: FindingRow[];
  evidence: EvidenceRow[];
}

export interface GraphNode {
  id: string;
  type: string;
  label: string;
  data: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  data: Record<string, unknown>;
}

export interface ScanGraph {
  scan_id: number;
  nodes: GraphNode[];
  edges: GraphEdge[];
  note: string;
}

export interface ReportFile {
  id: number;
  format: string;
  name: string;
  rel_path: string;
  size_bytes: number;
  generated_at: string | null;
  status: string;
  download_url: string;
}

export interface ReportGroup {
  scan_id: number;
  target: string;
  files: ReportFile[];
}

export interface ReportGeneratedFile {
  report_id: number;
  format: string;
  name: string;
  rel_path: string;
  size_bytes: number;
  sha256: string;
  download_url: string;
}

export interface ReportGenerateResult {
  scan_id: number;
  target: string;
  generated_at: string;
  directory: string;
  formats: string[];
  pdf_generated: boolean;
  warnings: string[];
  files: ReportGeneratedFile[];
  download_base: string;
}

export interface CompareChange {
  before: unknown;
  after: unknown;
}

export interface CompareChangedItem {
  key: string;
  changes: Record<string, CompareChange>;
  before: Record<string, unknown>;
  after: Record<string, unknown>;
}

export interface CompareCategory {
  added: Record<string, unknown>[];
  removed: Record<string, unknown>[];
  changed: CompareChangedItem[];
  counts: { added: number; removed: number; changed: number };
  status?: "compared" | "partial" | "not_comparable";
  coverage?: {
    base: string;
    other: string;
    modules: string[];
    base_modules?: string[];
    other_modules?: string[];
    reason?: string | null;
  };
}

export interface CompareScanHead {
  id: number;
  target: string;
  profile: string;
  mode: string;
  created_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
}

export interface CompareExpiredCert {
  hostname: string;
  valid_until: string;
  newly_expired: boolean;
}

export interface CompareResult {
  base: CompareScanHead;
  other: CompareScanHead;
  target: string;
  generated_at: string;
  summary: {
    totals: { added: number; removed: number; changed: number };
    per_category: Record<string, { added: number; removed: number; changed: number }>;
    not_comparable?: string[];
    partial?: string[];
  };
  categories: Record<string, CompareCategory>;
  expired_certificates: CompareExpiredCert[];
  notes: string[];
}

/* ---- Domain / DNS intelligence (Phase 2) ---- */
export interface DomainSnapshot {
  id: number;
  scan_id: number;
  target: string;
  name: string;
  registrar: string | null;
  registrar_iana_id: string | null;
  registrar_url: string | null;
  created_date: string | null;
  updated_date: string | null;
  expiration_date: string | null;
  statuses: string[];
  nameservers: string[];
  dnssec: boolean | null;
  redacted: boolean;
  source_url: string | null;
  fetched_at: string | null;
  scan_created_at: string | null;
}

export interface DkimRecord {
  selector: string;
  record: string;
  key_present: boolean;
}

export interface DnsSummaryItem {
  scan_id: number;
  target: string;
  record_sets: number;
  records: number;
  types: Record<string, number>;
  nameservers: string[];
  provider: string | null;
  dns_status: string | null;
  dnssec: boolean | null;
  spf: string | null;
  dmarc: string | null;
  dkim: DkimRecord[];
  collected_at: string | null;
  scan_created_at: string | null;
}

export interface DnsAnalysis {
  domain: string;
  dns_status: string;
  provider: string | null;
  nameservers: string[];
  nameserver_ips: Record<string, string[]>;
  a: string[];
  aaaa: string[];
  mx: string[];
  soa: string[];
  caa: string[];
  srv: { name: string; target: string }[];
  ptr: Record<string, string[]>;
  dnssec: boolean;
  ds_records: string[];
  spf: string | null;
  dmarc: string | null;
  dkim: DkimRecord[];
  txt: string[];
  email_signals: { spf: boolean; dmarc: boolean; dkim_selectors: string[] };
  queries: number;
}

export interface DnsRecordRow {
  id: number;
  name: string;
  record_type: string;
  ttl: number | null;
  values: string[];
  source: string | null;
  collected_at: string | null;
}

export interface DnsDetail {
  scan_id: number;
  target: string;
  scan_created_at: string | null;
  analysis: DnsAnalysis | null;
  records: DnsRecordRow[];
}

export interface NewScanPayload {
  target: string;
  profile: string;
  mode: "passive" | "active";
  authorized: boolean;
  modules?: string[];
  scope_note?: string;
  label?: string;
  requested_by?: "web" | "cli";
}

/* ---- Subdomain / IP intelligence snapshots (Phase 3) ---- */
export interface SubdomainSnapshot extends SubdomainRow {
  target: string | null;
  scan_created_at: string | null;
}

export interface IpSnapshot extends IpRow {
  target: string | null;
  scan_created_at: string | null;
}

/* ---- Phase 6 snapshots ---- */
export interface OpenPortSnapshot extends OpenPortRow {
  target: string | null;
  scan_created_at: string | null;
}

export interface RelatedAssetSnapshot extends RelatedAssetRow {
  target: string | null;
  scan_created_at: string | null;
}

/* ---- Phase 5 snapshots ---- */
export interface TlsSnapshot extends TlsRow {
  target: string | null;
  scan_created_at: string | null;
}

export interface EmailSnapshot extends EmailRow {
  target: string | null;
  scan_created_at: string | null;
}

/* ---- Phase 4 snapshots ---- */
export interface WafSnapshot extends WafRow {
  target: string | null;
  scan_created_at: string | null;
}

export interface CdnSnapshot extends CdnRow {
  target: string | null;
  scan_created_at: string | null;
}

export interface SecurityHeaderSnapshot extends SecurityHeaderRow {
  target: string | null;
  scan_created_at: string | null;
}

export interface TechnologySnapshot extends TechnologyRow {
  target: string | null;
  scan_created_at: string | null;
  urls?: string[];
  hosts?: string[];
  sources?: string[];
  url_count?: number;
  host_count?: number;
}
