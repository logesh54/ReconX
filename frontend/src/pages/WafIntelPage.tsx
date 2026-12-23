import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Download, PlusCircle, RefreshCw, Search, ShieldAlert } from "lucide-react";
import { api } from "../api";
import type { WafSnapshot } from "../types";
import { EmptyState, ErrorBox, PageHeader, Spinner, StatCard, fmtTime } from "../components/ui";
import { TargetScanSelect, useIntelScanResults } from "../components/TargetScanSelect";

function csvEscape(v: unknown): string {
  const s = v === null || v === undefined ? "" : String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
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

type WafW00fEntry = { detected?: boolean; firewall?: string | null; manufacturer?: string | null };
type WafEvidence = {
  // row evidence stores the matched entries as an array; scan evidence wraps them with meta
  wafw00f?: WafW00fEntry[] | { installed?: boolean; entries?: WafW00fEntry[]; error?: string | null };
  header_signals?: (string | { provider?: string; signal?: string })[];
};

function evidenceLines(ev: Record<string, unknown>): string[] {
  const e = ev as WafEvidence;
  const out: string[] = [];
  const ww = e.wafw00f;
  const entries: WafW00fEntry[] = Array.isArray(ww) ? ww : (ww && typeof ww === "object" && Array.isArray(ww.entries) ? ww.entries : []);
  for (const w of entries) {
    if (w && typeof w === "object" && w.firewall) {
      out.push(`wafw00f: ${w.firewall}${w.manufacturer ? ` (${w.manufacturer})` : ""}`);
    }
  }
  const addSignal = (raw: string) => {
    const text = raw.trim();
    if (text) out.push(text.toLowerCase().startsWith("header") ? text : `header: ${text}`);
  };
  for (const s of e.header_signals ?? []) {
    if (typeof s === "string" && s) addSignal(s);
    else if (s && typeof s === "object" && typeof s.signal === "string" && s.signal) addSignal(s.signal);
  }
  if (out.length === 0) {
    const installed = ww && !Array.isArray(ww) && typeof ww === "object" ? ww.installed : undefined;
    out.push(installed === false ? "wafw00f unavailable; no header signal" : "no WAF signal");
  }
  return out;
}

function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

export default function WafIntelPage() {
  const { items, options, selected, setSelected, loading, error, refresh } =
    useIntelScanResults<WafSnapshot>(
      () => api.intelWaf(),
      (scanId) => api.intelWaf(scanId),
      () => api.intelScanOptions("waf"),
    );
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<"all" | "detected" | "not_detected">("all");

  const stats = useMemo(() => {
    const urls = new Set(items.map((i) => i.url));
    const detectedUrls = new Set(items.filter((i) => i.detected).map((i) => i.url));
    const providers = new Set(items.filter((i) => i.detected && i.provider).map((i) => i.provider as string));
    return {
      urls: urls.size,
      detectedUrls: detectedUrls.size,
      providers: providers.size,
      notDetected: [...urls].filter((u) => !detectedUrls.has(u)).length,
    };
  }, [items]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((i) => {
      if (filter === "detected" && !i.detected) return false;
      if (filter === "not_detected" && i.detected) return false;
      if (!q) return true;
      return (
        i.url.toLowerCase().includes(q) ||
        (i.provider ?? "").toLowerCase().includes(q) ||
        (i.detection_method ?? "").toLowerCase().includes(q) ||
        (i.target ?? "").toLowerCase().includes(q)
      );
    });
  }, [items, query, filter]);

  const exportCsv = () => {
    const header = ["url", "provider", "detected", "confidence", "detection_method", "source", "target", "scan_id", "collected_at"];
    const lines = [header.join(",")];
    for (const i of filtered) {
      lines.push([i.url, i.provider ?? "", i.detected ? "true" : "false", i.confidence,
        i.detection_method ?? "", i.source ?? "", i.target ?? "", i.scan_id, i.collected_at ?? ""].map(csvEscape).join(","));
    }
    downloadBlob("reconx-waf-detections.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
  };

  const exportJson = () => downloadBlob("reconx-waf-detections.json", JSON.stringify({ items: filtered }, null, 2), "application/json");

  return (
    <>
      <PageHeader
        title="WAF Detection"
        subtitle="Web application firewall fingerprinting from wafw00f signatures plus provider-specific response headers — confirmed vs probable is labelled."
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
          id="waf-target"
          options={options}
          selected={selected}
          onChange={setSelected}
          countLabel={(n) => `${n} URL result${n === 1 ? "" : "s"}`}
        />
      )}

      {loading ? (
        <Spinner label="Loading WAF detections…" />
      ) : items.length === 0 ? (
        <EmptyState icon={ShieldAlert} title="No WAF detections yet">
          Run an authorized <span className="font-medium text-slate-200">Infrastructure Discovery</span> scan (or a
          custom scan including WAF detection) against a domain. wafw00f is used when installed; provider response
          headers provide secondary evidence.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-4">
            <StatCard label="URLs evaluated" value={stats.urls} icon={ShieldAlert} hint="evaluated URLs (selected scan)" />
            <StatCard label="With WAF" value={stats.detectedUrls} icon={ShieldAlert} hint="signature or header signal" />
            <StatCard label="WAF providers" value={stats.providers} icon={ShieldAlert} hint="distinct confirmed/probable providers" />
            <StatCard label="No detection" value={stats.notDetected} icon={ShieldAlert} hint="no wafw00f / header evidence" />
          </div>

          <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
            <div className="relative min-w-[220px] max-w-md flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                className="input pl-8"
                placeholder="Filter by URL, provider, method or target…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(["all", "detected", "not_detected"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setFilter(f)}
                  className={`chip border ${
                    filter === f
                      ? "border-blue-500/50 bg-blue-500/15 text-blue-200"
                      : "border-line bg-navy-900/60 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {f.replace("_", " ")}
                </button>
              ))}
            </div>
            <span className="ml-auto text-[12px] text-slate-500">
              {filtered.length} of {items.length} row{items.length === 1 ? "" : "s"}
            </span>
          </div>

          <div className="card overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>URL</th>
                  <th>Provider</th>
                  <th>Confidence</th>
                  <th>Detection method</th>
                  <th>Evidence</th>
                  <th>Scan</th>
                  <th>Collected</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((i) => (
                  <tr key={i.id}>
                    <td className="align-top">
                      <div className="break-all font-mono text-[12px] text-slate-100">{i.url}</div>
                      <div className="text-[11px] text-slate-500">{hostOf(i.url)}{i.target ? ` · ${i.target}` : ""}</div>
                    </td>
                    <td className="align-top">
                      {i.detected && i.provider ? (
                        <span className="chip border-sky-500/40 bg-sky-500/10 text-sky-300">{i.provider}</span>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="align-top">
                      <span
                        className={`chip border ${
                          i.confidence === "confirmed"
                            ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                            : i.confidence === "probable"
                              ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                              : "border-slate-500/40 bg-slate-500/10 text-slate-400"
                        }`}
                      >
                        {i.confidence.replace("_", " ")}
                      </span>
                    </td>
                    <td className="align-top text-[12px] text-slate-300">{i.detection_method?.replace("_", " ") ?? "—"}</td>
                    <td className="align-top">
                      <ul className="max-w-[320px] space-y-0.5 text-[11px] text-slate-400">
                        {evidenceLines(i.evidence).map((line, idx) => (
                          <li key={idx} className="break-all">{line}</li>
                        ))}
                      </ul>
                    </td>
                    <td className="align-top">
                      <Link to={`/scans/${i.scan_id}`} className="text-[12px] text-blue-300 hover:text-blue-200">
                        scan #{i.scan_id}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap align-top text-[11px] text-slate-500">{fmtTime(i.collected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            “confirmed” = wafw00f signature match or a provider-specific header (cf-ray, x-amzn-waf-action, x-iinfo, …);
            “probable” = weaker header heuristic only. WAF detection is signature-based and separate from CDN detection.
          </p>
        </>
      )}
    </>
  );
}
