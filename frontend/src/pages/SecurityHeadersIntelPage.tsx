import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  PlusCircle,
  RefreshCw,
  Search,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api } from "../api";
import type { EvidenceRow, SecurityHeaderSnapshot } from "../types";
import { EmptyState, ErrorBox, PageHeader, Spinner, StatCard, fmtTime } from "../components/ui";
import { TargetScanSelect, useIntelScanResults } from "../components/TargetScanSelect";

const ASSESSMENTS = ["correct", "weak", "missing", "not_assessed", "error"] as const;
const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const ASSESSMENT_RANK: Record<string, number> = {
  error: 0, missing: 1, weak: 2, not_assessed: 3, correct: 4,
};

function csvEscape(v: unknown): string {
  const s = v === null || v === undefined ? "" : String(v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function downloadBlob(name: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

function assessmentTone(a: string): string {
  if (a === "correct") return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300";
  if (a === "weak") return "border-amber-500/40 bg-amber-500/10 text-amber-300";
  if (a === "missing") return "border-red-500/40 bg-red-500/10 text-red-300";
  if (a === "error") return "border-rose-500/40 bg-rose-500/10 text-rose-300";
  return "border-slate-500/40 bg-slate-500/10 text-slate-300";
}

function severityTone(s: string): string {
  if (s === "critical" || s === "high") return "border-red-500/40 bg-red-500/10 text-red-300";
  if (s === "medium") return "border-amber-500/40 bg-amber-500/10 text-amber-300";
  if (s === "low") return "border-yellow-500/40 bg-yellow-500/10 text-yellow-200";
  return "border-sky-500/40 bg-sky-500/10 text-sky-300";
}

function assessmentLabel(a: string): string {
  if (a === "weak") return "present, misconfigured";
  return a.replace("_", " ");
}

export default function SecurityHeadersIntelPage() {
  const { items, options, selected: selectedScan, setSelected: setSelectedScan, loading, error, refresh } =
    useIntelScanResults<SecurityHeaderSnapshot>(
      () => api.intelSecurityHeaders(),
      (scanId) => api.intelSecurityHeaders(scanId),
      () => api.intelScanOptions("security-headers"),
    );
  const [hostQuery, setHostQuery] = useState("");
  const [query, setQuery] = useState("");
  const [assessment, setAssessment] = useState("all");
  const [headerFilter, setHeaderFilter] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [scheme, setScheme] = useState("all");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [showErrorRows, setShowErrorRows] = useState(false);
  const [evidenceByScan, setEvidenceByScan] = useState<Record<number, EvidenceRow[]>>({});
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState<string | null>(null);

  const headerOptions = useMemo(
    () => Array.from(new Set(items.map((i) => i.header_label))).sort(),
    [items],
  );

  const stats = useMemo(() => {
    const byAssessment: Record<string, number> = { correct: 0, weak: 0, missing: 0, not_assessed: 0, error: 0 };
    const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    let assessed = 0;
    for (const i of items) {
      byAssessment[i.assessment] = (byAssessment[i.assessment] ?? 0) + 1;
      // Probe-error rows carry severity "info" only as a placeholder; keep
      // them out of severity statistics and header conclusions.
      if (i.assessment !== "error") {
        assessed += 1;
        bySeverity[i.severity] = (bySeverity[i.severity] ?? 0) + 1;
      }
    }
    return { total: items.length, assessed, byAssessment, bySeverity };
  }, [items]);

  const errorRows = useMemo(
    () => items.filter((i) => i.assessment === "error"),
    [items],
  );

  const probeIssues = useMemo(() => {
    const groups = new Map<string, { hostname: string; scheme: string; rows: number; reason: string }>();
    for (const i of errorRows) {
      const key = `${i.hostname}|${i.scheme}`;
      const existing = groups.get(key);
      if (existing) {
        existing.rows += 1;
        continue;
      }
      const m = i.explanation.match(/unavailable:\s*(.+)$/i);
      groups.set(key, {
        hostname: i.hostname,
        scheme: i.scheme,
        rows: 1,
        reason: (m ? m[1] : i.explanation).slice(0, 220),
      });
    }
    return [...groups.values()];
  }, [errorRows]);

  const filtered = useMemo(() => {
    const hq = hostQuery.trim().toLowerCase();
    const q = query.trim().toLowerCase();
    const list = items.filter((i) => {
      if (assessment !== "all" && i.assessment !== assessment) return false;
      if (headerFilter !== "all" && i.header_label !== headerFilter) return false;
      if (severity !== "all" && i.severity !== severity) return false;
      if (scheme !== "all" && i.scheme !== scheme) return false;
      if (hq && !i.hostname.toLowerCase().includes(hq) && !i.url.toLowerCase().includes(hq)) return false;
      if (q) {
        const hay = [
          i.header_label, i.header_name, i.observed_value ?? "", i.explanation, i.impact,
          i.remediation, i.assessment, i.severity, i.target ?? "", String(i.scan_id), i.url,
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    return [...list].sort((a, b) => {
      const ra = ASSESSMENT_RANK[a.assessment] ?? 9;
      const rb = ASSESSMENT_RANK[b.assessment] ?? 9;
      if (ra !== rb) return ra - rb;
      return (b.scan_id - a.scan_id) || a.hostname.localeCompare(b.hostname)
        || a.scheme.localeCompare(b.scheme) || a.header_label.localeCompare(b.header_label);
    });
  }, [items, hostQuery, query, assessment, headerFilter, severity, scheme]);

  const tableRows = useMemo(() => {
    if (assessment === "error" || showErrorRows) return filtered;
    return filtered.filter((i) => i.assessment !== "error");
  }, [filtered, assessment, showErrorRows]);

  const hiddenErrorCount = filtered.length - tableRows.length;

  const selected = useMemo(
    () => items.find((i) => i.id === selectedId) ?? null,
    [items, selectedId],
  );

  const loadEvidence = async (row: SecurityHeaderSnapshot) => {
    setEvidenceError(null);
    if (evidenceByScan[row.scan_id]) return;
    setEvidenceLoading(true);
    try {
      const res = await api.scanResults(row.scan_id);
      setEvidenceByScan((prev) => ({ ...prev, [row.scan_id]: res.evidence }));
    } catch (e) {
      setEvidenceError(e instanceof Error ? e.message : String(e));
    } finally {
      setEvidenceLoading(false);
    }
  };

  const exportCsv = () => {
    const cols = [
      "hostname", "url", "scheme", "header_name", "header_label", "assessment", "severity",
      "present", "observed_value", "explanation", "impact", "remediation", "limitation",
      "evidence_id", "scan_id", "target", "collected_at", "scan_created_at",
    ];
    const lines = [cols.join(",")];
    for (const i of filtered) {
      const rec = i as unknown as Record<string, unknown>;
      lines.push(cols.map((c) => csvEscape(rec[c])).join(","));
    }
    downloadBlob("reconx-security-headers.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
  };

  const exportJson = () => downloadBlob(
    "reconx-security-headers.json", JSON.stringify({ items: filtered }, null, 2), "application/json",
  );

  const selectRow = (row: SecurityHeaderSnapshot) => {
    setSelectedId(row.id);
    setEvidenceError(null);
  };

  return (
    <>
      <PageHeader
        title="Security Headers"
        subtitle="Context-sensitive assessment of nine HTTP security headers over HTTPS and HTTP — missing, weak, correct, not assessed and error states are labelled; observations are not automatic vulnerabilities."
      >
        <button type="button" className="btn" onClick={refresh}>
          <RefreshCw className="h-4 w-4" /> Refresh
        </button>
        <button type="button" className="btn" onClick={exportCsv} disabled={filtered.length === 0}>
          <Download className="h-4 w-4" /> CSV
        </button>
        <button type="button" className="btn" onClick={exportJson} disabled={filtered.length === 0}>
          <Download className="h-4 w-4" /> JSON
        </button>
        <Link to="/scan/new" className="btn btn-primary">
          <PlusCircle className="h-4 w-4" /> New Reconnaissance
        </Link>
      </PageHeader>

      {error && <div className="mb-4"><ErrorBox message={error} /></div>}

      {options.length > 0 && (
        <TargetScanSelect
          id="security-headers-target"
          options={options}
          selected={selectedScan}
          onChange={(scanId) => {
            setSelectedScan(scanId);
            setSelectedId(null);
            setShowErrorRows(false);
          }}
          countLabel={(n) => `${n} header row${n === 1 ? "" : "s"}`}
        />
      )}

      {loading ? (
        <Spinner label="Loading security headers…" />
      ) : items.length === 0 ? (
        <EmptyState icon={ShieldCheck} title="No security headers assessments yet">
          Run an authorized <span className="font-medium text-slate-200">Infrastructure Discovery</span> scan
          (or a custom active scan including Security Headers) against a domain or IP. The module reuses same-scan
          HTTP probe evidence when available, otherwise it probes HTTPS and HTTP directly with the shared
          pinned/scope-checked safety layer.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
            <StatCard label="Headers assessed" value={stats.assessed} icon={ShieldCheck} hint={`of ${stats.total} total rows (error rows excluded)`} />
            <StatCard label="Correctly configured" value={stats.byAssessment.correct ?? 0} icon={CheckCircle2} hint="valid or acceptable configuration" />
            <StatCard label="Missing headers" value={stats.byAssessment.missing ?? 0} icon={XCircle} hint="not present on the response" />
            <StatCard label="Present but misconfigured" value={stats.byAssessment.weak ?? 0} icon={AlertTriangle} hint="header is sent, but value/directives are permissive or invalid" />
            <StatCard label="Not assessed" value={stats.byAssessment.not_assessed ?? 0} icon={Search} hint="context-dependent (e.g. HSTS on HTTP)" />
            <StatCard label="Probe issues" value={probeIssues.length} icon={AlertTriangle} hint={`${errorRows.length} header row${errorRows.length === 1 ? "" : "s"} unknown — not missing`} />
          </div>

          {probeIssues.length > 0 && (
            <div className="card mb-4 border-amber-500/35 p-4">
              <div className="flex flex-wrap items-start gap-3">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
                <div className="min-w-[240px] flex-1">
                  <div className="text-sm font-semibold text-amber-200">
                    Probe issues — headers unknown, not missing
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                    These host/scheme responses could not be reached during the scan. Header presence is
                    <span className="font-medium text-amber-200"> unknown</span> for them; do not treat them as absent.
                    Results for reachable schemes such as HTTPS are still shown below.
                  </p>
                  <ul className="mt-2 space-y-1 text-[11px] text-slate-400">
                    {probeIssues.map((g) => (
                      <li key={`${g.hostname}|${g.scheme}`} className="break-words">
                        <span className="font-mono text-slate-200">{g.hostname}</span>{" "}
                        <span className="chip border border-line bg-navy-900/60 text-slate-300">{g.scheme.toUpperCase()}</span>{" "}
                        <span className="text-amber-200/80">{g.reason}</span>{" "}
                        <span className="text-slate-500">({g.rows} header rows unknown)</span>
                      </li>
                    ))}
                  </ul>
                </div>
                {assessment !== "error" && (
                  <button type="button" className="btn px-2.5 py-1 text-[11px]" onClick={() => setShowErrorRows((v) => !v)}>
                    {showErrorRows ? "Hide error rows" : "Show error rows"}
                  </button>
                )}
              </div>
            </div>
          )}

          <div className="card mb-4 p-4">
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Severity breakdown (assessed rows)</span>
              {SEVERITIES.map((s) => (
                <span key={s} className={`chip border ${severityTone(s)}`}>
                  {s}: {stats.bySeverity[s] ?? 0}
                </span>
              ))}
              <span className="ml-auto text-[11px] text-slate-500">
                {tableRows.length} shown of {items.length} row{items.length === 1 ? "" : "s"}
                {hiddenErrorCount > 0 ? ` · ${hiddenErrorCount} probe-error row${hiddenErrorCount === 1 ? "" : "s"} hidden` : ""}
                {" "}· selected target scan
              </span>
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <div className="relative min-w-[190px] flex-1">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                <input
                  className="input pl-8"
                  placeholder="Filter host or URL…"
                  aria-label="Filter host or URL"
                  value={hostQuery}
                  onChange={(e) => setHostQuery(e.target.value)}
                />
              </div>
              <div className="relative min-w-[200px] flex-1">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                <input
                  className="input pl-8"
                  placeholder="Header, value, explanation…"
                  aria-label="Search header details"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </div>
              <select aria-label="Filter assessment" className="input w-auto max-w-[160px]" value={assessment} onChange={(e) => setAssessment(e.target.value)}>
                <option value="all">All assessments</option>
                {ASSESSMENTS.map((a) => <option key={a} value={a}>{assessmentLabel(a)}</option>)}
              </select>
              <select aria-label="Filter header" className="input w-auto" value={headerFilter} onChange={(e) => setHeaderFilter(e.target.value)}>
                <option value="all">All headers</option>
                {headerOptions.map((h) => <option key={h} value={h}>{h}</option>)}
              </select>
              <select aria-label="Filter severity" className="input w-auto" value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="all">All severities</option>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <select aria-label="Filter scheme" className="input w-auto" value={scheme} onChange={(e) => setScheme(e.target.value)}>
                <option value="all">HTTPS + HTTP</option>
                <option value="https">HTTPS</option>
                <option value="http">HTTP</option>
              </select>
            </div>
          </div>

          <div className="grid items-start gap-4 min-[1400px]:grid-cols-[minmax(0,1fr)_360px]">
            <div className="card min-w-0 overflow-x-auto">
              <table className="table-base table-compact">
                <thead>
                  <tr>
                    <th>Host / URL</th>
                    <th>Scheme</th>
                    <th>Header</th>
                    <th>Assessment</th>
                    <th>Severity</th>
                    <th className="hidden min-[1700px]:table-cell">Present</th>
                    <th className="hidden min-[1700px]:table-cell">Observed value</th>
                    <th>Scan</th>
                    <th className="sticky right-0 z-10 bg-[#0b1424]">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {tableRows.length === 0 ? (
                    <tr><td colSpan={9} className="py-6 text-center text-[12px] text-slate-500">
                      {hiddenErrorCount > 0
                        ? "No assessed header rows match the current filters. Probe-error rows are hidden; use Show error rows or the Error assessment filter to view them."
                        : "No rows match the current filters."}
                    </td></tr>
                  ) : tableRows.map((i) => (
                    <tr key={i.id} className={selectedId === i.id ? "bg-blue-500/5" : undefined}>
                      <td className="align-top">
                        <div className="max-w-[150px] break-all font-mono text-[12px] text-slate-100">{i.hostname}</div>
                        <div className="max-w-[150px] break-all text-[10px] text-slate-500">{i.url}</div>
                      </td>
                      <td className="align-top">
                        <span className="chip border-line bg-navy-900/60 text-slate-300">{i.scheme.toUpperCase()}</span>
                      </td>
                      <td className="align-top">
                        <div className="max-w-[145px] break-words text-[12px] text-slate-200" title={i.header_label}>{i.header_label}</div>
                      </td>
                      <td className="align-top">
                        <span className={`chip border ${assessmentTone(i.assessment)}`}>{assessmentLabel(i.assessment)}</span>
                      </td>
                      <td className="align-top">
                        <span className={`chip border ${severityTone(i.severity)}`}>{i.severity}</span>
                      </td>
                      <td className="hidden align-top text-[12px] text-slate-300 min-[1700px]:table-cell">
                        {i.assessment === "error" ? "unknown" : i.present ? "yes" : "no"}
                      </td>
                      <td className="hidden align-top min-[1700px]:table-cell">
                        {i.observed_value ? (
                          <code className="block max-w-[190px] break-all text-[11px] text-slate-300" title={i.observed_value}>
                            {i.observed_value.length > 80 ? `${i.observed_value.slice(0, 79)}…` : i.observed_value}
                          </code>
                        ) : <span className="text-slate-500">—</span>}
                      </td>
                      <td className="align-top">
                        <Link to={`/scans/${i.scan_id}`} className="text-[12px] text-blue-300 hover:text-blue-200">
                          scan #{i.scan_id}
                        </Link>
                        <div className="whitespace-nowrap text-[10px] text-slate-500">{fmtTime(i.scan_created_at ?? i.collected_at)}</div>
                      </td>
                      <td className="sticky right-0 z-10 bg-[#0b1424] align-top">
                        <button
                          type="button"
                          className={`btn px-2 py-1 text-[11px] ${selectedId === i.id ? "border-blue-500/60 bg-blue-500/10 text-blue-200" : ""}`}
                          aria-label={`View header details for ${i.header_label} on ${i.url}`}
                          onClick={() => selectRow(i)}
                        >
                          Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <aside className="card min-w-0 p-5 min-[1400px]:sticky min-[1400px]:top-16">
              {!selected ? (
                <div className="text-[12px] text-slate-400">
                  <div className="mb-1 flex items-center gap-2 text-sm font-semibold text-slate-200">
                    <Eye className="h-4 w-4 text-slate-500" /> Header details
                  </div>
                  Select <span className="text-slate-300">Details</span> on a row to inspect the observed response value,
                  technical explanation, security impact, remediation, limitations, scan timestamp and raw evidence.
                </div>
              ) : (
                <div className="space-y-4">
                  <div>
                    <div className="text-[11px] uppercase tracking-wide text-slate-500">Header details</div>
                    <div className="mt-1 flex flex-wrap items-center gap-2">
                      <h2 className="text-base font-semibold text-slate-100">{selected.header_label}</h2>
                      <span className={`chip border ${assessmentTone(selected.assessment)}`}>{assessmentLabel(selected.assessment)}</span>
                      <span className={`chip border ${severityTone(selected.severity)}`}>{selected.severity}</span>
                    </div>
                    <div className="mt-1 break-all font-mono text-[12px] text-slate-300">{selected.url}</div>
                    <div className="mt-0.5 text-[11px] text-slate-500">
                      host {selected.hostname} · {selected.scheme.toUpperCase()} · present:{" "}
                      {selected.assessment === "error"
                        ? "unknown (probe error)"
                        : selected.assessment === "weak"
                          ? "yes — misconfigured"
                          : selected.present ? "yes" : "no"}
                    </div>
                  </div>

                  <div className={`rounded-lg border p-3 text-[12px] ${
                    selected.assessment === "weak"
                      ? "border-amber-500/40 bg-amber-500/10 text-amber-100"
                      : selected.assessment === "correct"
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-100"
                        : selected.assessment === "missing"
                          ? "border-red-500/35 bg-red-500/10 text-red-100"
                          : selected.assessment === "error"
                            ? "border-rose-500/35 bg-rose-500/10 text-rose-100"
                            : "border-slate-500/35 bg-slate-500/10 text-slate-200"
                  }`}>
                    <div className="flex items-start gap-2">
                      {selected.assessment === "weak" && <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />}
                      {selected.assessment === "correct" && <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" />}
                      {selected.assessment === "missing" && <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-300" />}
                      {selected.assessment === "error" && <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" />}
                      {selected.assessment === "not_assessed" && <Search className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />}
                      <div className="min-w-0">
                        <div className="font-semibold">
                          {selected.assessment === "weak"
                            ? "Header is present — but misconfigured"
                            : selected.assessment === "correct"
                              ? "Header is present and correctly configured"
                              : selected.assessment === "missing"
                                ? "Header is not present on this response"
                                : selected.assessment === "error"
                                  ? "Header presence is unknown — probe failed"
                                  : "Header assessment is not applicable in this context"}
                        </div>
                        <p className="mt-1 text-[11px] leading-relaxed opacity-85">
                          {selected.assessment === "weak"
                            ? `${selected.header_label} is sent by the server, so it is NOT missing. Its value or directives are misconfigured/permissive — see the technical explanation and remediation below.`
                            : selected.assessment === "correct"
                              ? `${selected.header_label} is sent and its value/directives passed the context-specific checks (see explanation and limitations below).`
                              : selected.assessment === "missing"
                                ? `${selected.header_label} was not present in this response. This is a hardening observation, not automatically a vulnerability.`
                                : selected.assessment === "error"
                                  ? "The response could not be evaluated, so header presence is unknown — do not treat this as missing."
                                  : "The header is context-dependent here (for example HSTS on plain HTTP); see the technical explanation."}
                        </p>
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3 rounded-lg border border-line bg-navy-900/40 p-3 text-[12px]">
                    <div>
                      <div className="text-[10px] uppercase tracking-wide text-slate-500">Scan ID</div>
                      <Link to={`/scans/${selected.scan_id}`} className="text-blue-300 hover:text-blue-200">#{selected.scan_id}</Link>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase tracking-wide text-slate-500">Scan timestamp</div>
                      <div className="text-slate-300">{selected.scan_created_at ?? "—"}</div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase tracking-wide text-slate-500">Collected</div>
                      <div className="text-slate-300">{selected.collected_at ?? "—"}</div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase tracking-wide text-slate-500">Evidence ID</div>
                      <div className="font-mono text-slate-300">#{selected.evidence_id ?? "—"}</div>
                    </div>
                    <div className="col-span-2">
                      <div className="text-[10px] uppercase tracking-wide text-slate-500">Target</div>
                      <div className="text-slate-300">{selected.target ?? "—"}</div>
                    </div>
                  </div>

                  <div>
                    <div className="label">Observed response value</div>
                    {selected.observed_value !== null && selected.observed_value !== "" ? (
                      <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-navy-950/70 p-3 font-mono text-[11px] text-slate-200">{selected.observed_value}</pre>
                    ) : (
                      <div className={`rounded-lg border p-3 text-[12px] ${
                        selected.assessment === "error"
                          ? "border-amber-500/30 bg-amber-500/5 text-amber-200/90"
                          : "border-line bg-navy-950/70 text-slate-500"
                      }`}>
                        {selected.assessment === "error"
                          ? "Response unavailable — header presence is unknown. Do not treat this probe error as a missing header; check the reachable scheme (for example HTTPS) or rerun the scan."
                          : selected.assessment === "not_assessed"
                            ? "This header is not assessed in this context (see the technical explanation above)."
                            : selected.present
                              ? "Header was present but empty — see assessment above."
                              : "Header not present on this response."}
                      </div>
                    )}
                  </div>

                  <div>
                    <div className="label">Technical explanation</div>
                    <p className="text-[12px] leading-relaxed text-slate-300">{selected.explanation}</p>
                  </div>
                  <div>
                    <div className="label">Security impact</div>
                    <p className="text-[12px] leading-relaxed text-slate-400">{selected.impact}</p>
                  </div>
                  <div>
                    <div className="label">Recommended remediation</div>
                    <p className="text-[12px] leading-relaxed text-slate-300">{selected.remediation}</p>
                  </div>
                  <div>
                    <div className="label">Context &amp; limitations</div>
                    <p className="text-[12px] leading-relaxed text-slate-400">{selected.limitation ?? "—"}</p>
                  </div>

                  <div className="border-t border-line pt-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <div className="label mb-0">Evidence viewer</div>
                      <button
                        type="button"
                        className="btn ml-auto px-2 py-1 text-[11px]"
                        disabled={selected.evidence_id === null || evidenceLoading}
                        onClick={() => void loadEvidence(selected)}
                      >
                        <Eye className="h-3.5 w-3.5" /> {evidenceLoading && !evidenceByScan[selected.scan_id]
                          ? "Loading evidence…" : evidenceByScan[selected.scan_id] ? "Evidence loaded" : "View evidence"}
                      </button>
                    </div>
                    {evidenceError && <div className="mt-2"><ErrorBox message={evidenceError} /></div>}
                    {evidenceByScan[selected.scan_id] && (() => {
                      const ev = evidenceByScan[selected.scan_id].find((e) => e.id === selected.evidence_id);
                      if (!ev) {
                        return <p className="mt-2 text-[11px] text-amber-300">Evidence record #{selected.evidence_id} was not found in scan #{selected.scan_id}.</p>;
                      }
                      return (
                        <div className="mt-2 space-y-2">
                          <div className="text-[11px] text-slate-400">
                            <div><span className="text-slate-500">kind:</span> <span className="font-mono">{ev.kind}</span> · <span className="text-slate-500">module:</span> <span className="font-mono">{ev.module ?? "—"}</span></div>
                            <div><span className="text-slate-500">source:</span> {ev.source ?? "—"}</div>
                            <div><span className="text-slate-500">collected:</span> {ev.collected_at ?? "—"}</div>
                            {ev.note && <div><span className="text-slate-500">note:</span> {ev.note}</div>}
                          </div>
                          <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-navy-950/70 p-3 font-mono text-[11px] text-slate-300">{JSON.stringify(ev.payload_json, null, 2)}</pre>
                        </div>
                      );
                    })()}
                  </div>
                </div>
              )}
            </aside>
          </div>

          <p className="mt-2 text-[11px] text-slate-500">
            Missing and weak headers are context-sensitive hardening observations, not automatically vulnerabilities.
            A <span className="text-amber-200/90">weak</span> result means the header <span className="text-slate-300">is present but misconfigured</span> —
            never treat it as missing. HSTS on plain HTTP is marked not assessed. Probe failures are kept as explicit errors with presence shown as
            <span className="text-slate-400"> unknown</span> (never missing) and are summarized in the Probe issues panel;
            reachable schemes such as HTTPS remain assessable. Duplicate identical proxy/CDN header lines are collapsed
            before policy evaluation. Row evidence retains only the nine assessed security header values (bounded to 500 chars).
          </p>
        </>
      )}
    </>
  );
}
