import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Cpu, Download, PlusCircle, RefreshCw, Search } from "lucide-react";
import { api } from "../api";
import type { TechnologySnapshot } from "../types";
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

function evidenceSummary(ev: Record<string, unknown>): string[] {
  const sources = (ev.sources as string[] | undefined) ?? [];
  const items = (ev.evidence as Record<string, unknown>[] | undefined) ?? [];
  const out: string[] = [];
  for (const e of items) {
    if (!e) continue;
    if (typeof e.plugin === "string") out.push(`whatweb plugin ${e.plugin}`);
    else if (typeof e.header === "string") out.push(`${e.header}: ${String(e.value ?? "")}`);
    else if (typeof e.cookie_pattern === "string") out.push(`cookie ${e.cookie_pattern}`);
    else if (typeof e.body_pattern === "string") out.push(`body “${e.body_pattern}”`);
    else if (typeof e.meta_generator === "string") out.push(`meta generator “${e.meta_generator}”`);
    else if (typeof e.html_pattern === "string") out.push(`HTML ${e.html_pattern}`);
    else if (typeof e.measurement_id === "string") out.push(`measurement ${e.measurement_id}`);
    else if (typeof e.asset === "string") {
      const file = e.asset.split("/").pop() ?? e.asset;
      out.push(`${String(e.marker ?? "asset")} @ ${file}`);
    } else if (typeof e.tech === "string") out.push(`httpx tech ${e.tech}`);
    else if (typeof e.webserver === "string") out.push(`httpx webserver ${e.webserver}`);
  }
  if (out.length === 0) return sources.length ? [`sources: ${sources.join(", ")}`] : ["—"];
  return out.slice(0, 4);
}

function hostSummary(i: TechnologySnapshot): string[] {
  if (i.hosts && i.hosts.length) return i.hosts;
  return i.url ? [i.url] : [];
}

export default function TechnologyIntelPage() {
  const { items, options, selected, setSelected, loading, error, refresh } =
    useIntelScanResults<TechnologySnapshot>(
      () => api.intelTechnology(null, false),
      (scanId) => api.intelTechnology(scanId, true),
      () => api.intelScanOptions("technology"),
    );
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<"all" | "confirmed" | "probable">("all");

  const stats = useMemo(() => ({
    total: items.length,
    confirmed: items.filter((i) => i.confidence === "confirmed").length,
    probable: items.filter((i) => i.confidence === "probable").length,
    urlHits: items.reduce((n, i) => n + (i.url_count ?? 1), 0),
  }), [items]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((i) => {
      if (filter !== "all" && i.confidence !== filter) return false;
      if (!q) return true;
      return (
        i.name.toLowerCase().includes(q) ||
        (i.version ?? "").toLowerCase().includes(q) ||
        (i.category ?? "").toLowerCase().includes(q) ||
        (i.url ?? "").toLowerCase().includes(q) ||
        (i.source ?? "").toLowerCase().includes(q) ||
        (i.target ?? "").toLowerCase().includes(q) ||
        (i.hosts ?? []).some((h) => h.toLowerCase().includes(q)) ||
        (i.urls ?? []).some((u) => u.toLowerCase().includes(q))
      );
    });
  }, [items, query, filter]);

  const exportCsv = () => {
    const header = ["name", "version", "category", "confidence", "sources", "host_count", "hosts", "urls", "target", "scan_id", "collected_at"];
    const lines = [header.join(",")];
    for (const i of filtered) {
      lines.push([i.name, i.version ?? "", i.category ?? "", i.confidence, (i.sources ?? [i.source ?? ""]).join("+"),
        String(i.url_count ?? 1), (i.hosts ?? []).join(" "), (i.urls ?? [i.url ?? ""]).join(" "),
        i.target ?? "", i.scan_id, i.collected_at ?? ""].map(csvEscape).join(","));
    }
    downloadBlob("reconx-technologies.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
  };

  const exportJson = () => downloadBlob("reconx-technologies.json", JSON.stringify({ items: filtered }, null, 2), "application/json");

  return (
    <>
      <PageHeader
        title="Technology Fingerprinting"
        subtitle="Web servers, frameworks, CMS, languages and libraries from WhatWeb, httpx, response rules and JS/CSS bundles. The same technology seen on multiple hosts is grouped once with merged evidence and confidence."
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
          id="technology-target"
          options={options}
          selected={selected}
          onChange={setSelected}
          countLabel={(n) => `${n} host detection${n === 1 ? "" : "s"}`}
        />
      )}

      {loading ? (
        <Spinner label="Loading technologies…" />
      ) : items.length === 0 ? (
        <EmptyState icon={Cpu} title="No technologies fingerprinted yet">
          Run an authorized scan with <span className="font-medium text-slate-200">Technology Fingerprinting</span>{" "}
          (Infrastructure Discovery or a custom active scan). WhatWeb and ProjectDiscovery httpx are used when
          installed; built-in header/cookie/body rules always run.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-4">
            <StatCard label="Technologies" value={stats.total} icon={Cpu} hint="unique names in selected scan" />
            <StatCard label="Confirmed" value={stats.confirmed} icon={Cpu} hint="explicit header / generator meta / SDK" />
            <StatCard label="Probable" value={stats.probable} icon={Cpu} hint="signature / asset / body pattern" />
            <StatCard label="Host hits" value={stats.urlHits} icon={Cpu} hint="technology × host detections" />
          </div>

          <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
            <div className="relative min-w-[220px] max-w-md flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                className="input pl-8"
                placeholder="Filter by technology, version, category, URL or source…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(["all", "confirmed", "probable"] as const).map((f) => (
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
                  {f}
                </button>
              ))}
            </div>
            <span className="ml-auto text-[12px] text-slate-500">
              {filtered.length} of {items.length} detection{items.length === 1 ? "" : "s"}
            </span>
          </div>

          <div className="card overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Technology</th>
                  <th>Category</th>
                  <th>Hosts / URLs</th>
                  <th>Confidence</th>
                  <th>Source</th>
                  <th>Evidence</th>
                  <th>Scan</th>
                  <th>Collected</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((i) => (
                  <tr key={i.id}>
                    <td className="align-top">
                      <div className="text-[13px] font-medium text-slate-100">{i.name}</div>
                      {i.version && (
                        <span className="chip mt-1 border-blue-500/30 bg-blue-500/10 font-mono text-[10px] text-blue-200">
                          {i.version}
                        </span>
                      )}
                    </td>
                    <td className="align-top">
                      <span className="chip border-line bg-navy-900/60 text-[11px] text-slate-300">{i.category ?? "Other"}</span>
                    </td>
                    <td className="align-top">
                      {(() => {
                        const hosts = hostSummary(i);
                        return (
                          <div className="flex max-w-[260px] flex-wrap gap-1" title={(i.urls ?? [i.url ?? ""]).join("\n")}>
                            {hosts.slice(0, 3).map((h) => (
                              <span key={h} className="chip border-line bg-navy-900/60 font-mono text-[10px] text-slate-300">{h}</span>
                            ))}
                            {hosts.length > 3 && (
                              <span className="chip border-line bg-navy-900/60 text-[10px] text-slate-400">+{hosts.length - 3} more</span>
                            )}
                            {(i.url_count ?? 1) > hosts.length && (
                              <span className="text-[10px] text-slate-500">{i.url_count} URLs</span>
                            )}
                            {hosts.length === 0 && <span className="text-slate-500">—</span>}
                          </div>
                        );
                      })()}
                    </td>
                    <td className="align-top">
                      <span
                        className={`chip border ${
                          i.confidence === "confirmed"
                            ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                            : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                        }`}
                      >
                        {i.confidence}
                      </span>
                    </td>
                    <td className="align-top text-[12px] text-slate-300">{i.source ?? "—"}</td>
                    <td className="align-top">
                      <ul className="max-w-[280px] space-y-0.5 text-[11px] text-slate-400">
                        {evidenceSummary(i.evidence).map((line, idx) => (
                          <li key={idx} className="break-all">{line}</li>
                        ))}
                      </ul>
                    </td>
                    <td className="align-top">
                      <Link to={`/scans/${i.scan_id}`} className="text-[12px] text-blue-300 hover:text-blue-200">
                        scan #{i.scan_id}
                      </Link>
                      {i.target && <div className="text-[11px] text-slate-500">{i.target}</div>}
                    </td>
                    <td className="whitespace-nowrap align-top text-[11px] text-slate-500">{fmtTime(i.collected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            “confirmed” = explicit Server / X-Powered-By header, generator meta tag or SDK marker; “probable” = signature
            match (WhatWeb plugin, httpx rule, asset/body/cookie pattern). Versions are recorded only when the source supplied
            one. Rows are grouped by technology name across hosts; raw per-URL rows remain visible on the scan detail page.
          </p>
        </>
      )}
    </>
  );
}
