import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Cloud, Download, Globe2, PlusCircle, RefreshCw, Search, Server } from "lucide-react";
import { api } from "../api";
import type { IpSnapshot } from "../types";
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

function HostingBadges({ row }: { row: IpSnapshot }) {
  return (
    <div className="flex flex-wrap gap-1">
      {row.cloud_provider && (
        <span className="chip border-blue-500/40 bg-blue-500/10 text-blue-200">
          <Cloud className="h-3 w-3" /> {row.cloud_provider}
        </span>
      )}
      {row.is_hosting === true && !row.cloud_provider && (
        <span className="chip border-amber-500/40 bg-amber-500/10 text-amber-300">hosting</span>
      )}
      {row.is_hosting === false && !row.cloud_provider && (
        <span className="chip border-slate-500/40 bg-slate-500/10 text-slate-400">non-hosting</span>
      )}
      {!row.cloud_provider && row.is_hosting === null && <span className="text-slate-500">—</span>}
    </div>
  );
}

export default function IpIntelPage() {
  const { items, options, selected, setSelected, loading, error, refresh } =
    useIntelScanResults<IpSnapshot>(
      () => api.intelIp(),
      (scanId) => api.intelIp(scanId),
      () => api.intelScanOptions("ip"),
    );
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<"all" | "asn" | "cloud" | "hosting">("all");

  const stats = useMemo(() => ({
    total: items.length,
    withAsn: items.filter((i) => i.asn).length,
    providers: new Set(items.map((i) => i.cloud_provider).filter(Boolean)).size,
    hosting: items.filter((i) => i.is_hosting).length,
    countries: new Set(items.map((i) => i.country).filter(Boolean)).size,
  }), [items]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((i) => {
      if (filter === "asn" && !i.asn) return false;
      if (filter === "cloud" && !i.cloud_provider) return false;
      if (filter === "hosting" && !i.is_hosting) return false;
      if (!q) return true;
      return (
        i.ip.toLowerCase().includes(q) ||
        (i.asn ?? "").toLowerCase().includes(q) ||
        (i.asn_org ?? "").toLowerCase().includes(q) ||
        (i.ptr ?? "").toLowerCase().includes(q) ||
        (i.prefix ?? "").toLowerCase().includes(q) ||
        (i.country ?? "").toLowerCase().includes(q) ||
        (i.cloud_provider ?? "").toLowerCase().includes(q)
      );
    });
  }, [items, query, filter]);

  const exportCsv = () => {
    const header = ["ip", "version", "asn", "asn_org", "isp", "prefix", "country", "region", "city",
      "ptr", "is_hosting", "cloud_provider", "sources", "target", "scan_id", "collected_at"];
    const lines = [header.join(",")];
    for (const i of filtered) {
      lines.push([
        i.ip, i.version ?? "", i.asn ?? "", i.asn_org ?? "", i.isp ?? "", i.prefix ?? "", i.country ?? "",
        i.region ?? "", i.city ?? "", i.ptr ?? "", i.is_hosting === null ? "" : String(i.is_hosting),
        i.cloud_provider ?? "", i.sources.join("; "), i.target ?? "", i.scan_id, i.collected_at ?? "",
      ].map(csvEscape).join(","));
    }
    downloadBlob("reconx-ip-intelligence.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
  };

  const exportJson = () => {
    downloadBlob("reconx-ip-intelligence.json", JSON.stringify({ items: filtered }, null, 2), "application/json");
  };

  return (
    <>
      <PageHeader
        title="IP Intelligence"
        subtitle="Snapshot for the selected target scan: RDAP network registration, Team Cymru ASN/BGP prefix, reverse DNS and heuristic cloud/hosting indicators."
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
          id="ip-target"
          options={options}
          selected={selected}
          onChange={setSelected}
          countLabel={(n) => `${n} IP address${n === 1 ? "" : "es"}`}
        />
      )}

      {loading ? (
        <Spinner label="Loading IP intelligence…" />
      ) : items.length === 0 ? (
        <EmptyState icon={Server} title="No IP intelligence yet">
          Run an <span className="font-medium text-slate-200">IP Intelligence</span> scan against an IP address, or a
          domain scan that resolves addresses (Full Passive Recon / Infrastructure Discovery). RDAP network data, ASN,
          prefix, PTR and hosting indicators will appear here with their sources.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-4">
            <StatCard label="IP addresses" value={stats.total} icon={Server} hint="unique addresses (selected scan)" />
            <StatCard label="ASN identified" value={stats.withAsn} icon={NetworkIcon} hint="Team Cymru / RDAP origin AS" />
            <StatCard label="Cloud / hosting" value={stats.hosting} icon={Cloud} hint="heuristic indicator — not ownership proof" />
            <StatCard label="Cloud providers" value={stats.providers} icon={Cloud}
              hint={`${stats.countries} countr${stats.countries === 1 ? "y" : "ies"} observed`} />
          </div>

          <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
            <div className="relative min-w-[220px] max-w-md flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                className="input pl-8"
                placeholder="Filter by IP, ASN, organization, PTR, prefix or country…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(["all", "asn", "cloud", "hosting"] as const).map((f) => (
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
              {filtered.length} of {items.length} address{items.length === 1 ? "" : "es"}
            </span>
          </div>

          <div className="card overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>IP</th>
                  <th>ASN / Organization</th>
                  <th>Country</th>
                  <th>Prefix</th>
                  <th>Reverse DNS</th>
                  <th>Hosting / Cloud</th>
                  <th>Sources</th>
                  <th>Collected</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((i) => (
                  <tr key={i.ip}>
                    <td className="align-top">
                      <div className="font-mono text-[12px] text-slate-100">{i.ip}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
                        <span className="chip border-line bg-navy-900/60 text-[10px] text-slate-400">IPv{i.version ?? "?"}</span>
                        <Link to={`/scans/${i.scan_id}`} className="text-blue-300 hover:text-blue-200">
                          scan #{i.scan_id}
                        </Link>
                        {i.target && <span>· {i.target}</span>}
                      </div>
                    </td>
                    <td className="align-top">
                      {i.asn ? (
                        <span className="chip border-blue-500/30 bg-blue-500/10 font-mono text-blue-200">AS{i.asn}</span>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                      {i.asn_org && <div className="mt-1 max-w-[240px] text-[12px] text-slate-300">{i.asn_org}</div>}
                      {i.isp && i.isp !== i.asn_org && (
                        <div className="max-w-[240px] text-[11px] text-slate-500">ISP/org: {i.isp}</div>
                      )}
                    </td>
                    <td className="align-top text-slate-300">
                      {i.country ?? "—"}
                      {(i.region || i.city) && (
                        <div className="text-[11px] text-slate-500">{[i.region, i.city].filter(Boolean).join(", ")}</div>
                      )}
                    </td>
                    <td className="align-top font-mono text-[11px] text-slate-300">{i.prefix ?? "—"}</td>
                    <td className="align-top font-mono text-[11px] text-slate-300">{i.ptr ?? "—"}</td>
                    <td className="align-top"><HostingBadges row={i} /></td>
                    <td className="align-top">
                      <div className="flex flex-wrap gap-1">
                        {i.sources.length === 0 ? (
                          <span className="text-slate-500">—</span>
                        ) : (
                          i.sources.map((s) => (
                            <span key={s} className="chip border-line bg-navy-900/60 text-[10px] uppercase text-slate-400">
                              {s}
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                    <td className="whitespace-nowrap align-top text-[11px] text-slate-500">{fmtTime(i.collected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            Cloud/hosting labels are heuristic inferences from ASN, registry organization and network names — they are
            not proof of tenancy or ownership. Missing fields are shown as “—” (never guessed). City/region appear only
            when the optional IPinfo token is configured.
          </p>
        </>
      )}
    </>
  );
}

function NetworkIcon({ className }: { className?: string }) {
  return <Globe2 className={className} />;
}
