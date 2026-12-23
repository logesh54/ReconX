import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Cloud, Download, PlusCircle, RefreshCw, Search } from "lucide-react";
import { api } from "../api";
import type { CdnSnapshot } from "../types";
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

type CdnEvidence = {
  candidates?: { provider: string; confidence: string; evidence: { type: string; signal: string; confidence: string }[] }[];
  header_checked?: boolean;
  cname_error?: string | null;
};

function evidenceLines(ev: Record<string, unknown>, provider: string | null): string[] {
  const e = ev as CdnEvidence;
  const cands = (e.candidates ?? []).filter((c) => !provider || c.provider === provider);
  const out: string[] = [];
  for (const c of cands) {
    for (const sig of c.evidence ?? []) {
      const sigText = sig.signal ?? "";
      const startsWithType = sigText.toLowerCase().startsWith((sig.type ?? "").toLowerCase());
      out.push(startsWithType ? sigText : `${sig.type}: ${sigText}`);
    }
  }
  if (out.length === 0) out.push("no CDN signal");
  return out.slice(0, 4);
}

function candidateNames(ev: Record<string, unknown>): string[] {
  const e = ev as CdnEvidence;
  return (e.candidates ?? []).map((c) => `${c.provider} (${c.confidence})`);
}

export default function CdnIntelPage() {
  const { items, options, selected, setSelected, loading, error, refresh } =
    useIntelScanResults<CdnSnapshot>(
      () => api.intelCdn(),
      (scanId) => api.intelCdn(scanId),
      () => api.intelScanOptions("cdn"),
    );
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<"all" | "detected" | "not_detected">("all");

  const stats = useMemo(() => ({
    hosts: items.length,
    detected: items.filter((i) => i.detected).length,
    providers: new Set(items.filter((i) => i.detected && i.provider).map((i) => i.provider as string)).size,
    notDetected: items.filter((i) => !i.detected).length,
  }), [items]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((i) => {
      if (filter === "detected" && !i.detected) return false;
      if (filter === "not_detected" && i.detected) return false;
      if (!q) return true;
      return (
        i.hostname.toLowerCase().includes(q) ||
        (i.provider ?? "").toLowerCase().includes(q) ||
        (i.cname ?? "").toLowerCase().includes(q) ||
        i.ips.some((ip) => ip.includes(q)) ||
        (i.target ?? "").toLowerCase().includes(q)
      );
    });
  }, [items, query, filter]);

  const exportCsv = () => {
    const header = ["hostname", "provider", "detected", "confidence", "cname", "ips", "candidates", "header_checked", "target", "scan_id", "collected_at"];
    const lines = [header.join(",")];
    for (const i of filtered) {
      const e = i.evidence as CdnEvidence;
      lines.push([i.hostname, i.provider ?? "", i.detected ? "true" : "false", i.confidence,
        i.cname ?? "", i.ips.join("; "), candidateNames(i.evidence).join("; "),
        e.header_checked ? "true" : "false", i.target ?? "", i.scan_id, i.collected_at ?? ""].map(csvEscape).join(","));
    }
    downloadBlob("reconx-cdn-detections.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
  };

  const exportJson = () => downloadBlob("reconx-cdn-detections.json", JSON.stringify({ items: filtered }, null, 2), "application/json");

  return (
    <>
      <PageHeader
        title="CDN Detection"
        subtitle="CDN provider indicators from DNS CNAME patterns, response headers and ASN/ownership naming — never an origin-IP claim."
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
          id="cdn-target"
          options={options}
          selected={selected}
          onChange={setSelected}
          countLabel={(n) => `${n} host${n === 1 ? "" : "s"}`}
        />
      )}

      {loading ? (
        <Spinner label="Loading CDN detections…" />
      ) : items.length === 0 ? (
        <EmptyState icon={Cloud} title="No CDN detections yet">
          Run a <span className="font-medium text-slate-200">Full Passive Recon</span> or{" "}
          <span className="font-medium text-slate-200">Infrastructure Discovery</span> scan — CDN indicators come from
          DNS CNAMEs (e.g. *.cloudfront.net), dedicated response headers (cf-ray, x-amz-cf-id) and IP ownership naming.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-4">
            <StatCard label="Hostnames" value={stats.hosts} icon={Cloud} hint="evaluated hosts (selected scan)" />
            <StatCard label="CDN detected" value={stats.detected} icon={Cloud} hint="CNAME/header confirmed or ownership probable" />
            <StatCard label="CDN providers" value={stats.providers} icon={Cloud} hint="distinct providers" />
            <StatCard label="No CDN evidence" value={stats.notDetected} icon={Cloud} hint="no matching indicators" />
          </div>

          <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
            <div className="relative min-w-[220px] max-w-md flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                className="input pl-8"
                placeholder="Filter by hostname, provider, CNAME or IP…"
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
              {filtered.length} of {items.length} hostname{items.length === 1 ? "" : "s"}
            </span>
          </div>

          <div className="card overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>Provider</th>
                  <th>Confidence</th>
                  <th>Evidence</th>
                  <th>CNAME</th>
                  <th>IP addresses</th>
                  <th>Collected</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((i) => (
                  <tr key={i.hostname}>
                    <td className="align-top">
                      <div className="font-mono text-[12px] text-slate-100">{i.hostname}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
                        <Link to={`/scans/${i.scan_id}`} className="text-blue-300 hover:text-blue-200">scan #{i.scan_id}</Link>
                        {i.target && <span>· {i.target}</span>}
                        {(i.evidence as CdnEvidence).header_checked ? <span>· headers checked</span> : <span>· no HTTP evidence</span>}
                      </div>
                    </td>
                    <td className="align-top">
                      {i.detected && i.provider ? (
                        <span className="chip border-sky-500/40 bg-sky-500/10 text-sky-300">{i.provider}</span>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                      {i.detected && candidateNames(i.evidence).length > 1 && (
                        <div className="mt-1 max-w-[200px] text-[10px] text-slate-500" title={candidateNames(i.evidence).join(", ")}>
                          also: {candidateNames(i.evidence).filter((c) => !c.startsWith(`${i.provider} (`)).join(", ")}
                        </div>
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
                    <td className="align-top">
                      <ul className="max-w-[300px] space-y-0.5 text-[11px] text-slate-400">
                        {evidenceLines(i.evidence, i.provider).map((line, idx) => (
                          <li key={idx} className="break-all">{line}</li>
                        ))}
                      </ul>
                    </td>
                    <td className="align-top break-all font-mono text-[11px] text-slate-300">{i.cname ?? "—"}</td>
                    <td className="align-top">
                      {i.ips.length === 0 ? (
                        <span className="text-slate-500">—</span>
                      ) : (
                        <ul className="space-y-0.5 font-mono text-[11px] text-slate-300">
                          {i.ips.map((ip) => <li key={ip}>{ip}</li>)}
                        </ul>
                      )}
                    </td>
                    <td className="whitespace-nowrap align-top text-[11px] text-slate-500">{fmtTime(i.collected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            “confirmed” = dedicated CNAME or provider header fingerprint; “probable” = IP ownership / ASN naming only
            (shared infrastructure never proves ownership). Origin IPs are not inferred; CDN detection is separate
            from WAF detection.
          </p>
        </>
      )}
    </>
  );
}
