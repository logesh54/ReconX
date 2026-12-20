import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  CheckCircle2,
  Download,
  FileJson,
  Mail,
  PlusCircle,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api } from "../api";
import type { DnsDetail, DnsRecordRow, DnsSummaryItem } from "../types";
import { EmptyState, ErrorBox, PageHeader, Spinner, StatusBadge, fmtTime } from "../components/ui";

function shortValue(v: string | null, max = 64): string {
  if (!v) return "—";
  return v.length > max ? v.slice(0, max) + "…" : v;
}

function csvEscape(s: string): string {
  if (/[",\n\r]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

function download(filename: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function SignalBadge({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span
      className={`chip ${
        ok
          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
          : "border-amber-500/40 bg-amber-500/10 text-amber-300"
      }`}
    >
      {ok ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />} {label}
    </span>
  );
}

export default function DnsIntelPage() {
  const [summaries, setSummaries] = useState<DnsSummaryItem[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [detail, setDetail] = useState<DnsDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [query, setQuery] = useState("");

  const loadSummaries = async () => {
    try {
      const res = await api.intelDns();
      setSummaries(res.items);
      setError(null);
      setSelected((cur) => {
        if (cur !== null && res.items.some((i) => i.scan_id === cur)) return cur;
        return res.items.length > 0 ? res.items[0].scan_id : null;
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadSummaries();
  }, []);

  useEffect(() => {
    if (selected === null) {
      setDetail(null);
      return;
    }
    let stop = false;
    setDetailLoading(true);
    api
      .intelDnsScan(selected)
      .then((d) => {
        if (!stop) {
          setDetail(d);
          setTypeFilter("ALL");
        }
      })
      .catch((e) => {
        if (!stop) setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (!stop) setDetailLoading(false);
      });
    return () => {
      stop = true;
    };
  }, [selected]);

  const summary = summaries.find((s) => s.scan_id === selected) ?? null;
  const analysis = detail?.analysis ?? null;
  const records = detail?.records ?? [];

  const types = useMemo(() => Array.from(new Set(records.map((r) => r.record_type))).sort(), [records]);

  const filtered: DnsRecordRow[] = useMemo(() => {
    const q = query.trim().toLowerCase();
    return records.filter((r) => {
      if (typeFilter !== "ALL" && r.record_type !== typeFilter) return false;
      if (q && !r.name.toLowerCase().includes(q) && !r.values.join(" ").toLowerCase().includes(q)) return false;
      return true;
    });
  }, [records, typeFilter, query]);

  const exportJson = () => {
    if (!detail) return;
    download(`reconx-dns-${detail.target}-scan-${detail.scan_id}.json`, JSON.stringify(detail, null, 2), "application/json");
  };
  const exportCsv = () => {
    if (!detail) return;
    const header = ["name", "record_type", "ttl", "values", "source", "collected_at"];
    const lines = [header.join(",")].concat(
      records.map((r) =>
        [r.name, r.record_type, r.ttl === null ? "" : String(r.ttl), r.values.join(" | "), r.source ?? "", r.collected_at ?? ""]
          .map((v) => csvEscape(v))
          .join(","),
      ),
    );
    download(`reconx-dns-${detail.target}-scan-${detail.scan_id}.csv`, lines.join("\n") + "\n", "text/csv");
  };

  return (
    <>
      <PageHeader
        title="DNS Intelligence"
        subtitle="A/AAAA/MX/NS/TXT/SOA/CAA/SRV/DS records, DMARC + DKIM TXT, PTR lookups, DNSSEC and DNS provider indicators — with raw responses preserved as evidence."
      >
        <button type="button" className="btn" onClick={() => void loadSummaries()}>
          <RefreshCw className="h-4 w-4" /> Refresh
        </button>
        <Link to="/scan/new" className="btn btn-primary">
          <PlusCircle className="h-4 w-4" /> New Reconnaissance
        </Link>
      </PageHeader>

      {error && <div className="mb-4"><ErrorBox message={error} /></div>}

      {loading ? (
        <Spinner label="Loading DNS data…" />
      ) : summaries.length === 0 ? (
        <EmptyState icon={Server} title="No DNS data yet">
          Run a <span className="font-medium text-slate-200">Quick Recon</span> scan against a domain — DNS records,
          nameservers, DNSSEC status and email records (SPF/DMARC/DKIM) will appear here.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
            <label htmlFor="dns-target" className="label mb-0">Target</label>
            <select
              id="dns-target"
              className="input max-w-md"
              value={selected ?? ""}
              onChange={(e) => setSelected(Number(e.target.value))}
            >
              {summaries.map((s) => (
                <option key={s.scan_id} value={s.scan_id}>
                  {s.target} — scan #{s.scan_id} ({s.records} records, {fmtTime(s.scan_created_at)})
                </option>
              ))}
            </select>
            {summary && (
              <span className="ml-auto text-[12px] text-slate-500">
                collected {fmtTime(summary.collected_at)} ·{" "}
                <Link to={`/scans/${summary.scan_id}`} className="text-blue-300 hover:text-blue-200">
                  scan #{summary.scan_id}
                </Link>
              </span>
            )}
          </div>

          {detailLoading && !detail ? (
            <Spinner label="Loading records…" />
          ) : detail ? (
            <>
              <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
                <div className="card p-4">
                  <div className="label">Resolution</div>
                  <div className="flex items-center gap-2">
                    <StatusBadge
                      status={
                        analysis?.dns_status === "resolved"
                          ? "completed"
                          : analysis?.dns_status === "nxdomain"
                            ? "failed"
                            : "queued"
                      }
                      label={analysis?.dns_status ?? "unknown"}
                    />
                    <span className="text-[12px] text-slate-400">
                      {records.length} set{records.length === 1 ? "" : "s"} · {summary?.records ?? 0} record values
                    </span>
                  </div>
                  <div className="mt-2 text-[11px] text-slate-500">
                    A: {(analysis?.a ?? []).join(", ") || "—"}
                  </div>
                </div>

                <div className="card p-4">
                  <div className="label">DNS provider <span className="normal-case tracking-normal text-slate-600">(heuristic)</span></div>
                  <div className="text-base font-semibold text-slate-100">{analysis?.provider ?? "Unknown"}</div>
                  <div className="mt-1 text-[11px] text-slate-500">inferred from authoritative NS hostnames</div>
                  <div className="mt-2 flex items-center gap-2">
                    {analysis?.dnssec ? (
                      <span className="chip border-emerald-500/40 bg-emerald-500/10 text-emerald-300">
                        <ShieldCheck className="h-3 w-3" /> DNSSEC enabled
                      </span>
                    ) : (
                      <span className="chip border-amber-500/40 bg-amber-500/10 text-amber-300">
                        <ShieldAlert className="h-3 w-3" /> DNSSEC not detected
                      </span>
                    )}
                    <span className="text-[11px] text-slate-500">from DS records</span>
                  </div>
                </div>

                <div className="card p-4 xl:col-span-2">
                  <div className="label">Email DNS signals</div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SignalBadge ok={Boolean(analysis?.spf)} label={analysis?.spf ? "SPF present" : "SPF missing"} />
                    <SignalBadge ok={Boolean(analysis?.dmarc)} label={analysis?.dmarc ? "DMARC present" : "DMARC missing"} />
                    <SignalBadge
                      ok={Boolean(analysis?.dkim?.some((d) => d.key_present))}
                      label={
                        analysis?.dkim?.length
                          ? `DKIM selectors: ${analysis.dkim.map((d) => d.selector).join(", ")}`
                          : "DKIM: no selector found"
                      }
                    />
                  </div>
                  {analysis?.spf && (
                    <div className="mt-2 truncate font-mono text-[11px] text-slate-400" title={analysis.spf}>
                      SPF: {analysis.spf}
                    </div>
                  )}
                  {analysis?.dmarc && (
                    <div className="mt-1 truncate font-mono text-[11px] text-slate-400" title={analysis.dmarc}>
                      DMARC: {analysis.dmarc}
                    </div>
                  )}
                </div>
              </div>

              <div className="card mt-4 p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-200">Authoritative nameservers</h2>
                    <p className="mt-0.5 text-[11px] text-slate-500">
                      NS records with resolved addresses — passive lookups only
                    </p>
                  </div>
                  <Server className="h-4 w-4 text-slate-500" />
                </div>
                {analysis && analysis.nameservers.length > 0 ? (
                  <div className="mt-3 grid gap-2 md:grid-cols-2">
                    {analysis.nameservers.map((ns) => (
                      <div key={ns} className="rounded-lg border border-line bg-navy-900/40 px-3 py-2">
                        <div className="font-mono text-[12px] text-slate-200">{ns}</div>
                        <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-slate-500">
                          {(analysis.nameserver_ips[ns] ?? []).length === 0 ? (
                            <li>no addresses resolved</li>
                          ) : (
                            (analysis.nameserver_ips[ns] ?? []).map((ip) => (
                              <li key={ip} className="truncate" title={ip}>{ip}</li>
                            ))
                          )}
                        </ul>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="mt-2 text-[12px] text-slate-500">No NS records were returned for this domain.</p>
                )}
              </div>

              <div className="card mt-4">
                <div className="flex flex-wrap items-center gap-3 px-5 py-4">
                  <h2 className="text-sm font-semibold text-slate-200">DNS records</h2>
                  <span className="text-[11px] text-slate-500">
                    stored normalized rows · raw responses in scan evidence
                  </span>
                  <div className="ml-auto flex items-center gap-2">
                    <button type="button" className="btn" onClick={exportCsv} disabled={records.length === 0}>
                      <Download className="h-3.5 w-3.5" /> CSV
                    </button>
                    <button type="button" className="btn" onClick={exportJson}>
                      <FileJson className="h-3.5 w-3.5" /> JSON
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 border-t border-line px-5 py-3">
                  <div className="relative min-w-[200px] flex-1 max-w-sm">
                    <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                    <input
                      className="input pl-8"
                      placeholder="Filter name or value…"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {["ALL", ...types].map((t) => (
                      <button
                        key={t}
                        type="button"
                        onClick={() => setTypeFilter(t)}
                        className={`chip cursor-pointer ${
                          typeFilter === t
                            ? "border-blue-500 bg-blue-500/15 text-blue-200"
                            : "border-line bg-navy-900/50 text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        {t}
                        {t !== "ALL" && summary?.types[t] ? ` (${summary.types[t]})` : ""}
                      </button>
                    ))}
                  </div>
                </div>

                {filtered.length === 0 ? (
                  <div className="px-5 pb-5 text-[13px] text-slate-500">
                    {records.length === 0
                      ? "No DNS records stored for this scan."
                      : "No records match the current filter."}
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="table-base">
                      <thead>
                        <tr>
                          <th>Name</th>
                          <th>Type</th>
                          <th className="text-right">TTL</th>
                          <th>Value(s)</th>
                          <th>Collected</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filtered.map((r) => (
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
                            <td className="whitespace-nowrap align-top text-[11px] text-slate-500">
                              {fmtTime(r.collected_at)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {analysis && (analysis.mx.length > 0 || analysis.srv.length > 0 || Object.keys(analysis.ptr).length > 0) && (
                <div className="mt-4 grid gap-4 md:grid-cols-3">
                  <div className="card p-4">
                    <div className="label">MX</div>
                    {analysis.mx.length === 0 ? (
                      <div className="text-[12px] text-slate-500">none</div>
                    ) : (
                      <ul className="space-y-1 font-mono text-[11px] text-slate-300">
                        {analysis.mx.map((m) => <li key={m} className="break-all">{m}</li>)}
                      </ul>
                    )}
                  </div>
                  <div className="card p-4">
                    <div className="label">SRV</div>
                    {analysis.srv.length === 0 ? (
                      <div className="text-[12px] text-slate-500">none on common service prefixes</div>
                    ) : (
                      <ul className="space-y-1 font-mono text-[11px] text-slate-300">
                        {analysis.srv.map((s, i) => <li key={i} className="break-all">{s.name} → {s.target}</li>)}
                      </ul>
                    )}
                  </div>
                  <div className="card p-4">
                    <div className="label">PTR (resolved addresses)</div>
                    {Object.keys(analysis.ptr).length === 0 ? (
                      <div className="text-[12px] text-slate-500">none</div>
                    ) : (
                      <ul className="space-y-1 font-mono text-[11px] text-slate-300">
                        {Object.entries(analysis.ptr).slice(0, 6).map(([k, v]) => (
                          <li key={k} className="truncate" title={`${k} → ${v.join(", ")}`}>{k} → {v.join(", ")}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              )}

              <p className="mt-3 flex items-center gap-1.5 text-[11px] text-slate-500">
                <Mail className="h-3.5 w-3.5" />
                Email findings here are informational observations from DNS only; SPF/DMARC/DKIM policy analysis lives on the Email Security page.
              </p>
            </>
          ) : null}
        </>
      )}
    </>
  );
}
