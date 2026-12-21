import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Ban, FileJson, RefreshCw, TerminalSquare } from "lucide-react";
import { api } from "../api";
import type { EmailRow, Scan, ScanLog, ScanResults, SecurityHeaderRow, TlsRow } from "../types";
import {
  EmptyState,
  ErrorBox,
  PageHeader,
  Spinner,
  StatusBadge,
  fmtDuration,
  fmtTime,
} from "../components/ui";

function isActive(s: Scan | null): boolean {
  return !!s && (s.status === "queued" || s.status === "running");
}

function SummaryItem({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="text-[10px] font-semibold uppercase tracking-[0.1em] text-slate-500">{label}</div>
      <div className="mt-0.5 text-[13px] text-slate-200">{children}</div>
    </div>
  );
}

export default function ScanDetail() {
  const { id } = useParams();
  const scanId = Number(id);
  const [scan, setScan] = useState<Scan | null>(null);
  const [results, setResults] = useState<ScanResults | null>(null);
  const [logs, setLogs] = useState<ScanLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);

  const load = useCallback(async () => {
    if (!Number.isFinite(scanId)) {
      setError("Invalid scan id.");
      setLoading(false);
      return;
    }
    try {
      const [s, r, l] = await Promise.all([
        api.scan(scanId),
        api.scanResults(scanId),
        api.scanLog(scanId, 300),
      ]);
      setScan(s);
      setResults(r);
      setLogs(l.items);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!isActive(scan)) return;
    const t = setTimeout(() => void load(), 1200);
    return () => clearTimeout(t);
  }, [scan, load]);

  const cancel = async () => {
    setCancelling(true);
    setActionError(null);
    try {
      await api.cancelScan(scanId);
      await load();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setCancelling(false);
    }
  };

  if (loading && !scan) return <Spinner label="Loading scan…" />;
  if (error && !scan) {
    return (
      <>
        <PageHeader title={`Scan #${id}`}>
          <Link to="/scans" className="btn"><ArrowLeft className="h-4 w-4" /> Scan History</Link>
        </PageHeader>
        <ErrorBox message={error} />
      </>
    );
  }
  if (!scan) return null;

  const modules = scan.modules ?? [];
  const findings = results?.findings ?? [];
  const evidence = results?.evidence ?? [];
  const rawCounts: Array<[string, number]> = results
    ? [
        ["dns_records", results.dns_records.length],
        ["subdomains", results.subdomains.length],
        ["ip_addresses", results.ip_addresses.length],
        ["asn_information", results.asn_information.length],
        ["waf_detections", results.waf_detections.length],
        ["cdn_detections", results.cdn_detections.length],
        ["security_headers", results.security_headers.length],
        ["technologies", results.technologies.length],
        ["tls_certificates", results.tls_certificates.length],
        ["email_security", results.email_security.length],
        ["related_assets", results.related_assets.length],
        ["open_ports", results.open_ports.length],
      ]
    : [];
  const assetCounts = rawCounts.filter((pair) => pair[1] > 0);
  const active = isActive(scan);

  return (
    <>
      <PageHeader
        title={`Scan #${scan.id}`}
        subtitle={`${scan.target} · ${scan.target_kind} · profile ${scan.profile} · ${scan.mode} mode`}
      >
        <Link to="/scans" className="btn"><ArrowLeft className="h-4 w-4" /> Scan History</Link>
        <button type="button" className="btn" onClick={() => void load()}>
          <RefreshCw className="h-4 w-4" /> Refresh
        </button>
        {active && (
          <button type="button" className="btn btn-danger" onClick={() => void cancel()} disabled={cancelling}>
            <Ban className="h-4 w-4" /> {cancelling ? "Cancelling…" : "Cancel scan"}
          </button>
        )}
      </PageHeader>

      {actionError && <div className="mb-4"><ErrorBox message={actionError} /></div>}

      {/* progress */}
      <div className="card mb-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <StatusBadge status={scan.status} />
            {scan.cancel_requested && active && (
              <span className="text-[12px] text-amber-300">cancellation requested — finishing current module</span>
            )}
            {scan.error && <span className="text-[12px] text-red-300">{scan.error}</span>}
          </div>
          <div className="text-[12px] text-slate-400">
            {scan.progress.done}/{scan.progress.total} modules · {scan.progress.percent}%
          </div>
        </div>
        <div className="mt-3 h-2 overflow-hidden rounded-full bg-navy-700">
          <div
            className={`h-full rounded-full transition-all ${
              scan.status === "failed"
                ? "bg-red-500"
                : scan.status === "cancelled"
                  ? "bg-slate-500"
                  : "bg-blue-500"
            }`}
            style={{ width: `${scan.progress.percent}%` }}
          />
        </div>

        <div className="mt-5 grid grid-cols-2 gap-4 md:grid-cols-4">
          <SummaryItem label="Target">{scan.target}</SummaryItem>
          <SummaryItem label="Profile">{scan.profile}</SummaryItem>
          <SummaryItem label="Mode">
            <span className={scan.mode === "active" ? "text-amber-300" : "text-emerald-300"}>{scan.mode}</span>
          </SummaryItem>
          <SummaryItem label="Authorized">{scan.authorized ? "yes" : "no"}</SummaryItem>
          <SummaryItem label="Created">{fmtTime(scan.created_at)}</SummaryItem>
          <SummaryItem label="Started">{fmtTime(scan.started_at)}</SummaryItem>
          <SummaryItem label="Finished">{fmtTime(scan.finished_at)}</SummaryItem>
          <SummaryItem label="Duration">{fmtDuration(scan.duration_ms)}</SummaryItem>
        </div>
        {scan.scope_note && (
          <div className="mt-4 rounded-lg border border-line bg-navy-950/60 px-3 py-2 text-[12px] text-slate-300">
            <span className="text-slate-500">Scope note:</span> {scan.scope_note}
          </div>
        )}
        {((scan.options?.unavailable_modules?.length ?? 0) > 0 || (scan.options?.filtered_modules?.length ?? 0) > 0) && (
          <div className="mt-3 flex flex-wrap gap-2 text-[11px] text-slate-500">
            {(scan.options?.unavailable_modules ?? []).length > 0 && (
              <span>Not in this build: <span className="font-mono">{scan.options.unavailable_modules!.join(", ")}</span></span>
            )}
            {(scan.options?.filtered_modules ?? []).length > 0 && (
              <span>Skipped in passive mode: <span className="font-mono">{scan.options.filtered_modules!.join(", ")}</span></span>
            )}
          </div>
        )}
      </div>

      {/* modules */}
      <div className="card mb-4">
        <div className="flex items-center justify-between px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-200">Module progress</h2>
          <span className="text-[11px] text-slate-500">isolated per-module execution · timeouts enforced</span>
        </div>
        {modules.length === 0 ? (
          <div className="px-5 pb-5 text-[13px] text-slate-400">This scan has no modules recorded.</div>
        ) : (
          <div className="divide-y divide-line-soft">
            {modules.map((m) => (
              <div key={m.id} className="px-5 py-4">
                <div className="flex flex-wrap items-center gap-3">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full border border-line bg-navy-900 text-[11px] text-slate-400">
                    {m.order_index + 1}
                  </span>
                  <div className="min-w-0">
                    <div className="text-[13px] font-medium text-slate-100">{m.title || m.name}</div>
                    <div className="font-mono text-[11px] text-slate-500">{m.name}</div>
                  </div>
                  <span className="chip border-line bg-navy-900/60 text-slate-400">{m.activity}</span>
                  <div className="ml-auto flex items-center gap-3">
                    {m.duration_ms !== null && (
                      <span className="text-[11px] text-slate-500">{fmtDuration(m.duration_ms)}</span>
                    )}
                    <StatusBadge status={m.status} />
                  </div>
                </div>
                {m.summary && <div className="mt-2 text-[12px] text-slate-300">{m.summary}</div>}
                {m.error && <div className="mt-1 text-[12px] text-red-300">{m.error}</div>}
                {m.counts && Object.keys(m.counts).length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {Object.entries(m.counts).map(([k, v]) => (
                      <span key={k} className="chip border-line bg-navy-900/60 text-slate-300">
                        {k}: {v}
                      </span>
                    ))}
                  </div>
                )}
                {m.details && (
                  <details className="mt-2">
                    <summary className="cursor-pointer text-[11px] text-slate-500 hover:text-slate-300">
                      Module details (JSON)
                    </summary>
                    <pre className="mt-2 max-h-64 overflow-auto rounded-lg border border-line bg-navy-950/80 p-3 text-[11px] leading-relaxed text-slate-300">
                      {JSON.stringify(m.details, null, 2)}
                    </pre>
                  </details>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        {/* findings */}
        <div className="card">
          <div className="px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">Findings</h2>
            <p className="mt-0.5 text-[11px] text-slate-500">
              confirmed ≠ observation: heuristic items are always labelled.
            </p>
          </div>
          {findings.length === 0 ? (
            <div className="px-5 pb-5 text-[13px] text-slate-500">
              {active ? "Findings appear as modules complete." : "No findings recorded for this scan."}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="table-base">
                <thead>
                  <tr>
                    <th>Finding</th>
                    <th>Severity</th>
                    <th>Classification</th>
                    <th>Module</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <div className="font-medium text-slate-100">{f.title}</div>
                        {f.description && <div className="text-[11px] text-slate-400">{f.description}</div>}
                      </td>
                      <td><StatusBadge status={f.severity} /></td>
                      <td><StatusBadge status={f.classification} /></td>
                      <td className="font-mono text-[11px] text-slate-400">{f.module}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* evidence */}
        <div className="card">
          <div className="flex items-center justify-between px-5 py-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-200">Evidence</h2>
              <p className="mt-0.5 text-[11px] text-slate-500">raw source payloads with source + timestamp</p>
            </div>
            <FileJson className="h-4 w-4 text-slate-500" />
          </div>
          {evidence.length === 0 ? (
            <div className="px-5 pb-5 text-[13px] text-slate-500">No evidence recorded.</div>
          ) : (
            <div className="divide-y divide-line-soft">
              {evidence.map((ev) => (
                <div key={ev.id} className="px-5 py-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="chip border-blue-500/30 bg-blue-500/10 text-blue-200">{ev.kind}</span>
                    <span className="text-[11px] text-slate-500">
                      source: {ev.source ?? "—"} · {fmtTime(ev.collected_at)}
                    </span>
                    <span className="ml-auto font-mono text-[10px] text-slate-600">#{ev.id}</span>
                  </div>
                  {ev.note && <div className="mt-1 text-[12px] text-slate-400">{ev.note}</div>}
                  <details className="mt-1">
                    <summary className="cursor-pointer text-[11px] text-slate-500 hover:text-slate-300">
                      Payload
                    </summary>
                    <pre className="mt-2 max-h-60 overflow-auto rounded-lg border border-line bg-navy-950/80 p-3 text-[11px] leading-relaxed text-slate-300">
                      {JSON.stringify(ev.payload_json, null, 2)}
                    </pre>
                  </details>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* RDAP domain registration */}
      {results?.domain && (
        <div className="card mt-4 p-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-200">Domain registration (RDAP)</h2>
            {results.domain.redacted && (
              <span className="chip border-amber-500/40 bg-amber-500/10 text-amber-300">redacted / partial</span>
            )}
          </div>
          <div className="mt-3 grid grid-cols-2 gap-4 md:grid-cols-4">
            <SummaryItem label="Registrar">{results.domain.registrar ?? "—"}</SummaryItem>
            <SummaryItem label="IANA ID">{results.domain.registrar_iana_id ?? "—"}</SummaryItem>
            <SummaryItem label="Registered">{results.domain.created_date ?? "—"}</SummaryItem>
            <SummaryItem label="Expires">{results.domain.expiration_date ?? "—"}</SummaryItem>
          </div>
          {(results.domain.statuses.length > 0 || results.domain.nameservers.length > 0) && (
            <div className="mt-4 flex flex-wrap items-center gap-1.5">
              {results.domain.statuses.map((s) => (
                <span key={s} className="chip border-line bg-navy-900/60 text-slate-300">{s}</span>
              ))}
              {results.domain.nameservers.map((n) => (
                <span key={n} className="chip border-blue-500/30 bg-blue-500/10 font-mono text-blue-200">{n}</span>
              ))}
            </div>
          )}
        </div>
      )}

      {/* DNS records */}
      {results && results.dns_records.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">DNS records</h2>
            <span className="text-[11px] text-slate-500">
              {results.dns_records.length} record set{results.dns_records.length === 1 ? "" : "s"} · normalized from raw responses
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th className="text-right">TTL</th>
                  <th>Value(s)</th>
                </tr>
              </thead>
              <tbody>
                {results.dns_records.map((r) => (
                  <tr key={r.id}>
                    <td className="break-all align-top font-mono text-[12px] text-slate-200">{r.name}</td>
                    <td className="align-top">
                      <span className="chip border-line bg-navy-900/60 text-slate-300">{r.record_type}</span>
                    </td>
                    <td className="align-top text-right tabular-nums text-slate-400">{r.ttl ?? "—"}</td>
                    <td className="align-top">
                      <ul className="space-y-0.5 font-mono text-[11px] text-slate-300">
                        {r.values.map((v, i) => (
                          <li key={i} className="break-all">{v}</li>
                        ))}
                      </ul>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Subdomains */}
      {results && results.subdomains.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">Subdomains</h2>
            <span className="text-[11px] text-slate-500">
              {results.subdomains.length} hostname{results.subdomains.length === 1 ? "" : "s"} · passive discovery → DNS resolution
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Subdomain</th>
                  <th>DNS</th>
                  <th>IP addresses</th>
                  <th>CNAME</th>
                  <th>Sources</th>
                  <th>Flag</th>
                </tr>
              </thead>
              <tbody>
                {results.subdomains.map((s) => (
                  <tr key={s.id}>
                    <td className="align-top font-mono text-[12px] text-slate-100">{s.hostname}</td>
                    <td className="align-top">
                      <span className="chip border-line bg-navy-900/60 text-slate-300">{s.dns_status ?? "unknown"}</span>
                    </td>
                    <td className="align-top">
                      {s.ip_addresses.length === 0 ? (
                        <span className="text-slate-500">—</span>
                      ) : (
                        <ul className="space-y-0.5 font-mono text-[11px] text-slate-300">
                          {s.ip_addresses.map((ip) => <li key={ip}>{ip}</li>)}
                        </ul>
                      )}
                    </td>
                    <td className="align-top font-mono text-[11px] text-slate-300">
                      {s.cname.length === 0 ? "—" : s.cname.join(", ")}
                    </td>
                    <td className="align-top">
                      <div className="flex flex-wrap gap-1">
                        {s.discovery_sources.map((src) => (
                          <span key={src} className="chip border-line bg-navy-900/60 text-[11px] text-slate-300">{src}</span>
                        ))}
                      </div>
                    </td>
                    <td className="align-top">
                      {s.is_wildcard ? (
                        <span className="chip border-amber-500/40 bg-amber-500/10 text-amber-300">wildcard</span>
                      ) : (
                        <span className="text-slate-600">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* IP intelligence */}
      {results && results.ip_addresses.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">IP intelligence</h2>
            <span className="text-[11px] text-slate-500">
              {results.ip_addresses.length} address{results.ip_addresses.length === 1 ? "" : "es"} · RDAP network + ASN + PTR
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>IP</th>
                  <th>ASN</th>
                  <th>Organization</th>
                  <th>Country</th>
                  <th>Prefix</th>
                  <th>Hosting / Cloud</th>
                  <th>PTR</th>
                  <th>Sources</th>
                </tr>
              </thead>
              <tbody>
                {results.ip_addresses.map((ip) => (
                  <tr key={ip.id}>
                    <td className="align-top font-mono text-[12px] text-slate-100">
                      {ip.ip}
                      <div className="text-[10px] text-slate-500">IPv{ip.version ?? "?"}</div>
                    </td>
                    <td className="align-top font-mono text-[11px] text-blue-200">{ip.asn ? `AS${ip.asn}` : "—"}</td>
                    <td className="align-top max-w-[260px] text-[12px] text-slate-300">{ip.asn_org ?? "—"}</td>
                    <td className="align-top text-slate-300">{ip.country ?? "—"}</td>
                    <td className="align-top font-mono text-[11px] text-slate-300">{ip.prefix ?? "—"}</td>
                    <td className="align-top">
                      <div className="flex flex-wrap gap-1">
                        {ip.cloud_provider && (
                          <span className="chip border-blue-500/40 bg-blue-500/10 text-blue-200">{ip.cloud_provider}</span>
                        )}
                        {ip.is_hosting === true && !ip.cloud_provider && (
                          <span className="chip border-amber-500/40 bg-amber-500/10 text-amber-300">hosting</span>
                        )}
                        {!ip.cloud_provider && ip.is_hosting !== true && <span className="text-slate-500">—</span>}
                      </div>
                    </td>
                    <td className="align-top font-mono text-[11px] text-slate-300">{ip.ptr ?? "—"}</td>
                    <td className="align-top">
                      <div className="flex flex-wrap gap-1">
                        {ip.sources.map((src) => (
                          <span key={src} className="chip border-line bg-navy-900/60 text-[10px] uppercase text-slate-400">{src}</span>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="px-5 pb-4 text-[11px] text-slate-500">
            Cloud/hosting labels are heuristic inferences from ASN and registry names, not proof of ownership.
          </p>
        </div>
      )}

      {/* ASN information */}
      {results && results.asn_information.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">ASN information</h2>
            <span className="text-[11px] text-slate-500">
              {results.asn_information.length} unique AS / prefix pair{results.asn_information.length === 1 ? "" : "s"}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>ASN</th>
                  <th>Organization</th>
                  <th>Prefix</th>
                  <th>Registry</th>
                  <th>Country</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {results.asn_information.map((a) => (
                  <tr key={a.id}>
                    <td className="align-top font-mono text-[12px] text-blue-200">AS{a.asn}</td>
                    <td className="align-top max-w-[300px] text-[12px] text-slate-300">{a.name ?? "—"}</td>
                    <td className="align-top font-mono text-[11px] text-slate-300">{a.prefix ?? "—"}</td>
                    <td className="align-top text-slate-300">{a.registry ?? "—"}</td>
                    <td className="align-top text-slate-300">{a.country ?? "—"}</td>
                    <td className="align-top text-[11px] text-slate-500">{a.source ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* HTTP/HTTPS analysis */}
      {results && results.http_analysis.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">HTTP/HTTPS analysis</h2>
            <span className="text-[11px] text-slate-500">
              {results.http_analysis.length} host{results.http_analysis.length === 1 ? "" : "s"} probed · security headers are observations, not vulnerability claims
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>HTTPS</th>
                  <th>HTTP</th>
                  <th>HTTP→HTTPS</th>
                  <th>Server</th>
                  <th>Missing security headers</th>
                  <th>Cookies</th>
                </tr>
              </thead>
              <tbody>
                {results.http_analysis.map((p) => (
                  <tr key={p.host}>
                    <td className="align-top">
                      <div className="font-mono text-[12px] text-slate-100">{p.host}</div>
                      {p.title && <div className="max-w-[200px] truncate text-[11px] text-slate-500" title={p.title}>{p.title}</div>}
                    </td>
                    <td className="align-top">
                      {p.https_available ? (
                        <span className="chip border-emerald-500/40 bg-emerald-500/10 text-emerald-300">HTTP {p.https.status}</span>
                      ) : (
                        <span className="chip border-red-500/40 bg-red-500/10 text-red-300" title={p.https.error ?? ""}>down</span>
                      )}
                    </td>
                    <td className="align-top">
                      {p.http_available ? (
                        <span className="chip border-line bg-navy-900/60 text-slate-300">HTTP {p.http.status}</span>
                      ) : (
                        <span className="text-slate-500">down</span>
                      )}
                    </td>
                    <td className="align-top">
                      {p.http_redirects_to_https ? (
                        <span className="chip border-emerald-500/40 bg-emerald-500/10 text-emerald-300">redirects</span>
                      ) : (
                        <span className="chip border-amber-500/40 bg-amber-500/10 text-amber-300">no redirect</span>
                      )}
                    </td>
                    <td className="align-top font-mono text-[11px] text-slate-300">{p.server ?? "—"}</td>
                    <td className="align-top">
                      {p.missing_security_headers.length === 0 ? (
                        <span className="text-[11px] text-emerald-300">all present</span>
                      ) : (
                        <div className="flex max-w-[260px] flex-wrap gap-1">
                          {p.missing_security_headers.map((h) => (
                            <span key={h} className="chip border-line bg-navy-900/60 text-[10px] text-slate-400">{h}</span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="align-top text-[11px] text-slate-400">
                      {p.security && p.security.cookies.length > 0 ? (
                        <>
                          <div>{p.security.cookies.length} cookie(s)</div>
                          {p.insecure_cookies.length > 0 && (
                            <div className="text-amber-300/90">no Secure: {p.insecure_cookies.join(", ")}</div>
                          )}
                        </>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Security headers */}      {results && results.security_headers.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">Security headers assessment</h2>
            <span className="text-[11px] text-slate-500">
              {results.security_headers.length} row{results.security_headers.length === 1 ? "" : "s"} · context-sensitive observations (missing / weak / correct / not assessed / error)
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Host / URL</th>
                  <th>Scheme</th>
                  <th>Header</th>
                  <th>Assessment</th>
                  <th>Severity</th>
                  <th>Observed value</th>
                  <th>Explanation / remediation</th>
                </tr>
              </thead>
              <tbody>
                {results.security_headers.map((h: SecurityHeaderRow) => (
                  <tr key={h.id}>
                    <td className="align-top">
                      <div className="font-mono text-[12px] text-slate-100">{h.hostname}</div>
                      <div className="max-w-[220px] break-all text-[11px] text-slate-500">{h.url}</div>
                    </td>
                    <td className="align-top"><span className="chip border-line bg-navy-900/60 text-[11px] text-slate-300">{h.scheme.toUpperCase()}</span></td>
                    <td className="align-top text-[12px] text-slate-200">{h.header_label}</td>
                    <td className="align-top">
                      <span className={`chip border text-[11px] ${
                        h.assessment === "correct" ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                          : h.assessment === "weak" ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                            : h.assessment === "missing" ? "border-red-500/40 bg-red-500/10 text-red-300"
                              : h.assessment === "error" ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
                                : "border-slate-500/40 bg-slate-500/10 text-slate-300"
                      }`}>{h.assessment.replace("_", " ")}</span>
                    </td>
                    <td className="align-top">
                      <span className={`chip border text-[11px] ${
                        h.severity === "critical" || h.severity === "high" ? "border-red-500/40 bg-red-500/10 text-red-300"
                          : h.severity === "medium" ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                            : h.severity === "low" ? "border-yellow-500/40 bg-yellow-500/10 text-yellow-200"
                              : "border-sky-500/40 bg-sky-500/10 text-sky-300"
                      }`}>{h.severity}</span>
                    </td>
                    <td className="align-top">
                      {h.observed_value ? (
                        <code className="block max-w-[200px] break-all text-[11px] text-slate-300" title={h.observed_value}>
                          {h.observed_value.length > 60 ? `${h.observed_value.slice(0, 59)}…` : h.observed_value}
                        </code>
                      ) : <span className="text-slate-500">—</span>}
                    </td>
                    <td className="align-top">
                      <div className="max-w-[360px] text-[11px] text-slate-400">{h.explanation}</div>
                      {h.remediation && <div className="mt-1 max-w-[360px] text-[11px] text-slate-500"><span className="text-slate-400">Remediation:</span> {h.remediation}</div>}
                      {h.evidence_id !== null && <div className="mt-1 text-[10px] text-slate-600">evidence #{h.evidence_id}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* WAF detections */}
      {results && results.waf_detections.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">WAF detection</h2>
            <span className="text-[11px] text-slate-500">
              {results.waf_detections.length} row{results.waf_detections.length === 1 ? "" : "s"} · signature-based (wafw00f + header heuristics)
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>URL</th>
                  <th>Provider</th>
                  <th>Confidence</th>
                  <th>Method</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {results.waf_detections.map((w) => (
                  <tr key={w.id}>
                    <td className="align-top break-all font-mono text-[12px] text-slate-100">{w.url}</td>
                    <td className="align-top">
                      {w.detected && w.provider ? (
                        <span className="chip border-sky-500/40 bg-sky-500/10 text-sky-300">{w.provider}</span>
                      ) : (
                        <span className="text-slate-500">not detected</span>
                      )}
                    </td>
                    <td className="align-top">
                      <span className="chip border-line bg-navy-900/60 text-slate-300">{w.confidence.replace("_", " ")}</span>
                    </td>
                    <td className="align-top text-[12px] text-slate-300">{w.detection_method?.replace("_", " ") ?? "—"}</td>
                    <td className="align-top text-[11px] text-slate-500">{w.source ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* CDN detections */}
      {results && results.cdn_detections.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">CDN detection</h2>
            <span className="text-[11px] text-slate-500">
              {results.cdn_detections.length} hostname{results.cdn_detections.length === 1 ? "" : "s"} · CNAME / headers / ownership evidence
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>Provider</th>
                  <th>Confidence</th>
                  <th>CNAME</th>
                  <th>IP addresses</th>
                </tr>
              </thead>
              <tbody>
                {results.cdn_detections.map((c) => (
                  <tr key={c.hostname}>
                    <td className="align-top font-mono text-[12px] text-slate-100">{c.hostname}</td>
                    <td className="align-top">
                      {c.detected && c.provider ? (
                        <span className="chip border-sky-500/40 bg-sky-500/10 text-sky-300">{c.provider}</span>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="align-top">
                      <span className="chip border-line bg-navy-900/60 text-slate-300">{c.confidence.replace("_", " ")}</span>
                    </td>
                    <td className="align-top break-all font-mono text-[11px] text-slate-300">{c.cname ?? "—"}</td>
                    <td className="align-top">
                      {c.ips.length === 0 ? (
                        <span className="text-slate-500">—</span>
                      ) : (
                        <ul className="space-y-0.5 font-mono text-[11px] text-slate-300">
                          {c.ips.map((ip) => <li key={ip}>{ip}</li>)}
                        </ul>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Technologies */}
      {results && results.technologies.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">Technologies</h2>
            <span className="text-[11px] text-slate-500">
              {results.technologies.length} detection{results.technologies.length === 1 ? "" : "s"} · WhatWeb / httpx / built-in rules
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Technology</th>
                  <th>Version</th>
                  <th>Category</th>
                  <th>URL</th>
                  <th>Confidence</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {results.technologies.map((t) => (
                  <tr key={t.id}>
                    <td className="align-top text-[12px] font-medium text-slate-100">{t.name}</td>
                    <td className="align-top font-mono text-[11px] text-blue-200">{t.version ?? "—"}</td>
                    <td className="align-top">
                      <span className="chip border-line bg-navy-900/60 text-[11px] text-slate-300">{t.category ?? "Other"}</span>
                    </td>
                    <td className="align-top break-all font-mono text-[11px] text-slate-300">{t.url ?? "—"}</td>
                    <td className="align-top">
                      <span className="chip border-line bg-navy-900/60 text-slate-300">{t.confidence}</span>
                    </td>
                    <td className="align-top text-[11px] text-slate-500">{t.source ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TLS certificates */}
      {results && results.tls_certificates.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">TLS/SSL analysis</h2>
            <span className="text-[11px] text-slate-500">
              {results.tls_certificates.length} certificate{results.tls_certificates.length === 1 ? "" : "s"} · direct handshake (port 443)
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>Subject / Issuer</th>
                  <th>Valid until</th>
                  <th>Protocols</th>
                  <th>SAN</th>
                  <th>Key</th>
                  <th>HSTS</th>
                </tr>
              </thead>
              <tbody>
                {results.tls_certificates.map((t: TlsRow) => {
                  const st = t.evidence?.status ?? {};
                  const supported = t.protocols.filter((p) => p.supported);
                  return (
                    <tr key={t.id}>
                      <td className="align-top">
                        <div className="break-all font-mono text-[12px] text-slate-100">{t.hostname}:{t.port}</div>
                        <div className="mt-1 flex flex-wrap gap-1">
                          {st.expired && <span className="chip border-red-500/40 bg-red-500/10 text-[10px] text-red-300">expired</span>}
                          {!st.expired && st.expiring_soon && <span className="chip border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-300">expiring soon</span>}
                          {st.self_signed && <span className="chip border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-300">self-signed</span>}
                        </div>
                      </td>
                      <td className="align-top">
                        <div className="max-w-[230px] break-words text-[11px] text-slate-300">{t.subject ?? "—"}</div>
                        <div className="max-w-[230px] break-words text-[11px] text-slate-500">{t.issuer ?? "—"}</div>
                      </td>
                      <td className="align-top whitespace-nowrap font-mono text-[11px] text-slate-300">{t.valid_until ?? "—"}</td>
                      <td className="align-top">
                        <div className="flex max-w-[170px] flex-wrap gap-1">
                          {supported.length > 0 ? supported.map((pr) => (
                            <span
                              key={pr.version}
                              className={`chip border text-[10px] ${
                                pr.version === "TLSv1" || pr.version === "TLSv1.1"
                                  ? "border-red-500/40 bg-red-500/10 text-red-300"
                                  : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                              }`}
                            >
                              {pr.version}
                            </span>
                          )) : <span className="text-[11px] text-slate-500">—</span>}
                        </div>
                      </td>
                      <td className="align-top max-w-[210px] break-all text-[11px] text-slate-400">
                        {(t.san ?? []).join(", ") || "—"}
                      </td>
                      <td className="align-top whitespace-nowrap text-[11px] text-slate-300">
                        {t.public_key_type ? `${t.public_key_type.replace("Encryption", "")}${t.key_bits ? ` ${t.key_bits}` : ""}` : "—"}
                        <div className="text-[10px] text-slate-500">{t.signature_algorithm ?? ""}</div>
                      </td>
                      <td className="align-top">
                        <span
                          className={`chip border text-[11px] ${
                            t.hsts === true
                              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                              : t.hsts === false
                                ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                                : "border-slate-500/40 bg-slate-500/10 text-slate-400"
                          }`}
                        >
                          {t.hsts === true ? "set" : t.hsts === false ? "missing" : "n/a"}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Email security */}
      {results && results.email_security.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">Email security</h2>
            <span className="text-[11px] text-slate-500">
              {results.email_security.length} domain{results.email_security.length === 1 ? "" : "s"} · passive DNS (SPF / DMARC / DKIM / MX / DNSSEC)
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>MX</th>
                  <th>SPF</th>
                  <th>DMARC</th>
                  <th>DKIM</th>
                  <th>DNSSEC</th>
                  <th>Observations</th>
                </tr>
              </thead>
              <tbody>
                {results.email_security.map((e: EmailRow) => {
                  const findings = e.observations?.findings ?? [];
                  return (
                    <tr key={e.id}>
                      <td className="align-top break-all font-mono text-[12px] text-slate-100">{e.domain}</td>
                      <td className="align-top text-[11px] text-slate-300">
                        {e.mx.length > 0 ? e.mx.map((m) => `${m.preference} ${m.exchange}`).join(", ") : "none"}
                      </td>
                      <td className="align-top">
                        {e.spf ? (
                          <>
                            <span className="chip border-line bg-navy-900/60 text-[11px] text-slate-200">all: {e.spf.all}</span>
                            <div className="mt-1 text-[10px] text-slate-500">
                              {e.spf.lookups} lookup{e.spf.lookups === 1 ? "" : "s"}
                              {e.spf.records > 1 ? ` · ${e.spf.records} records` : ""}
                            </div>
                          </>
                        ) : <span className="chip border-red-500/40 bg-red-500/10 text-[11px] text-red-300">missing</span>}
                      </td>
                      <td className="align-top">
                        {e.dmarc ? (
                          <>
                            <span className="chip border-line bg-navy-900/60 text-[11px] text-slate-200">
                              {e.dmarc.policy ? `p=${e.dmarc.policy}` : "no p="}
                              {e.dmarc.pct !== null && e.dmarc.pct < 100 ? ` · pct ${e.dmarc.pct}%` : ""}
                            </span>
                            {e.dmarc.rua && <div className="mt-1 max-w-[200px] break-all text-[10px] text-slate-500">rua {e.dmarc.rua}</div>}
                          </>
                        ) : <span className="chip border-red-500/40 bg-red-500/10 text-[11px] text-red-300">missing</span>}
                      </td>
                      <td className="align-top text-[11px] text-slate-300">
                        {e.dkim.length > 0 ? (
                          <div className="flex max-w-[210px] flex-wrap gap-1">
                            {e.dkim.slice(0, 3).map((d) => (
                              <span key={d.selector} className="whitespace-nowrap rounded border border-line bg-navy-900/60 px-1 py-0.5 text-[10px]">
                                {d.selector}{d.key_present ? "" : " (no key)"}
                              </span>
                            ))}
                            {e.dkim.length > 3 && <span className="whitespace-nowrap text-[10px] text-slate-500">+{e.dkim.length - 3} more</span>}
                          </div>
                        ) : "none at common selectors"}
                      </td>
                      <td className="align-top">
                        <span className={`chip border text-[11px] ${e.dnssec ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" : "border-slate-500/40 bg-slate-500/10 text-slate-400"}`}>
                          {e.dnssec ? "enabled" : "not enabled"}
                        </span>
                      </td>
                      <td className="align-top">
                        {findings.length === 0 ? (
                          <span className="text-[11px] text-emerald-300">no findings</span>
                        ) : (
                          <ul className="max-w-[300px] space-y-0.5 text-[11px] text-slate-300">
                            {findings.map((f, idx) => (
                              <li key={idx} className="break-words">
                                <span className="uppercase text-slate-500">[{f.severity}]</span> {f.title}
                                <span className="text-slate-500"> ({f.classification})</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Open ports */}
      {results && results.open_ports.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">Open ports &amp; services</h2>
            <span className="text-[11px] text-slate-500">
              {results.open_ports.length} open port{results.open_ports.length === 1 ? "" : "s"} · naabu top-100 TCP + nmap -sV (authorized)
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Host IP</th>
                  <th>Port</th>
                  <th>Proto</th>
                  <th>State</th>
                  <th>Service</th>
                  <th>Product</th>
                  <th>Version</th>
                  <th>Banner</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {results.open_ports.map((p) => (
                  <tr key={p.id}>
                    <td className="align-top whitespace-nowrap font-mono text-[11px] text-slate-200">{p.ip}</td>
                    <td className="align-top font-mono text-[12px] text-slate-100">{p.port}</td>
                    <td className="align-top text-[11px] text-slate-400">{p.protocol}</td>
                    <td className="align-top">
                      <span className="chip border-emerald-500/40 bg-emerald-500/10 text-[11px] text-emerald-300">{p.state}</span>
                    </td>
                    <td className="align-top text-[12px] text-slate-200">{p.service ?? "—"}</td>
                    <td className="align-top text-[11px] text-slate-300">{p.product ?? "—"}</td>
                    <td className="align-top font-mono text-[11px] text-blue-200">{p.version ?? "—"}</td>
                    <td className="align-top max-w-[230px] break-all text-[11px] text-slate-400">{p.banner ?? "—"}</td>
                    <td className="align-top text-[11px] text-slate-500">{p.source ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Related assets */}
      {results && results.related_assets.length > 0 && (
        <div className="card mt-4">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">Related assets</h2>
            <span className="text-[11px] text-slate-500">
              {results.related_assets.length} row{results.related_assets.length === 1 ? "" : "s"} · passive evidence links (relationship does not imply ownership)
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Type</th>
                  <th>Relationship</th>
                  <th>Confidence</th>
                  <th>Source</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {results.related_assets.map((r) => (
                  <tr key={r.id}>
                    <td className="align-top break-words font-mono text-[12px] text-slate-100">{r.asset}</td>
                    <td className="align-top text-[11px] text-slate-400">{r.asset_type ?? "—"}</td>
                    <td className="align-top">
                      <span className="chip border-line bg-navy-900/60 text-[11px] text-slate-300">{r.relationship_type ?? "—"}</span>
                    </td>
                    <td className="align-top">
                      <span className={`chip border text-[11px] ${r.confidence === "high" ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" : "border-amber-500/40 bg-amber-500/10 text-amber-300"}`}>
                        {r.confidence}
                      </span>
                    </td>
                    <td className="align-top break-all text-[11px] text-slate-400">{r.discovery_source ?? "—"}</td>
                    <td className="align-top">
                      <ul className="max-w-[300px] space-y-0.5 text-[11px] text-slate-400">
                        {Object.entries(r.evidence ?? {}).map(([k, v]) => (
                          <li key={k} className="break-words">
                            <span className="text-slate-500">{k}:</span>{" "}
                            {Array.isArray(v) ? v.join(", ") : typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)}
                          </li>
                        ))}
                      </ul>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* other result sets summary */}
      <div className="card mt-4 p-5">
        <h2 className="text-sm font-semibold text-slate-200">Result sets</h2>
        {assetCounts.length === 0 ? (
          <p className="mt-2 text-[12px] text-slate-500">
            No additional reconnaissance asset tables have rows for this scan.
          </p>
        ) : (
          <div className="mt-3 flex flex-wrap gap-2">
            {assetCounts.map(([k, n]) => (
              <span key={k} className="chip border-line bg-navy-900/60 text-slate-300">
                {k}: {n}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* logs */}
      <div className="card mt-4">
        <div className="flex items-center justify-between px-5 py-4">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <TerminalSquare className="h-4 w-4 text-slate-400" /> Execution log
          </h2>
          <span className="text-[11px] text-slate-500">{logs.length} line{logs.length === 1 ? "" : "s"}</span>
        </div>
        {logs.length === 0 ? (
          <div className="px-5 pb-5 text-[13px] text-slate-500">No log lines yet.</div>
        ) : (
          <div className="max-h-80 overflow-auto border-t border-line bg-navy-950/70 px-5 py-3 font-mono text-[11px] leading-relaxed">
            {logs.map((l) => (
              <div key={l.id} className="flex gap-2">
                <span className="shrink-0 text-slate-600">{fmtTime(l.ts)}</span>
                <span className={`shrink-0 ${l.level === "ERROR" ? "text-red-400" : l.level === "WARNING" ? "text-amber-400" : "text-blue-400"}`}>
                  {l.level.padEnd(5)}
                </span>
                <span className="shrink-0 text-slate-500">[{l.module ?? "-"}]</span>
                <span className="text-slate-300">{l.message}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );
}
