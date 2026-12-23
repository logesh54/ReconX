import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Download, Network, PlusCircle, RefreshCw, Search } from "lucide-react";
import { api } from "../api";
import type { SubdomainSnapshot } from "../types";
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

const DNS_TONE: Record<string, string> = {
  resolved: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  nxdomain: "border-slate-500/40 bg-slate-500/10 text-slate-400",
  nodata: "border-slate-500/40 bg-slate-500/10 text-slate-400",
  timeout: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  error: "border-red-500/40 bg-red-500/10 text-red-300",
};

export default function SubdomainsIntelPage() {
  const { items, options, selected, setSelected, loading, error, refresh } =
    useIntelScanResults<SubdomainSnapshot>(
      () => api.intelSubdomains(),
      (scanId) => api.intelSubdomains(scanId),
      () => api.intelScanOptions("subdomains"),
    );
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | "resolved" | "unresolved" | "wildcard">("all");

  const stats = useMemo(() => {
    const resolved = items.filter((i) => i.dns_status === "resolved").length;
    const wildcard = items.filter((i) => i.is_wildcard).length;
    return { total: items.length, resolved, unresolved: items.length - resolved, wildcard };
  }, [items]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((i) => {
      if (statusFilter === "resolved" && i.dns_status !== "resolved") return false;
      if (statusFilter === "unresolved" && i.dns_status === "resolved") return false;
      if (statusFilter === "wildcard" && !i.is_wildcard) return false;
      if (!q) return true;
      return (
        i.hostname.toLowerCase().includes(q) ||
        (i.dns_status ?? "").toLowerCase().includes(q) ||
        i.ip_addresses.some((ip) => ip.includes(q)) ||
        i.cname.some((c) => c.toLowerCase().includes(q)) ||
        i.discovery_sources.some((s) => s.toLowerCase().includes(q))
      );
    });
  }, [items, query, statusFilter]);

  const exportCsv = () => {
    const header = ["hostname", "target", "dns_status", "ip_addresses", "cname", "discovery_sources",
      "is_wildcard", "first_seen_at", "last_seen_at", "scan_id"];
    const lines = [header.join(",")];
    for (const i of filtered) {
      lines.push([
        i.hostname, i.target ?? "", i.dns_status ?? "", i.ip_addresses.join("; "), i.cname.join("; "),
        i.discovery_sources.join("; "), i.is_wildcard ? "true" : "false",
        i.first_seen_at ?? "", i.last_seen_at ?? "", i.scan_id,
      ].map(csvEscape).join(","));
    }
    downloadBlob("reconx-subdomains.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
  };

  const exportJson = () => {
    downloadBlob("reconx-subdomains.json", JSON.stringify({ items: filtered }, null, 2), "application/json");
  };

  return (
    <>
      <PageHeader
        title="Subdomain Discovery"
        subtitle="Discovered hostnames in the selected target scan: passive discovery source, DNS resolution status, addresses, CNAME and wildcard flags."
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
          id="subdomains-target"
          options={options}
          selected={selected}
          onChange={setSelected}
          countLabel={(n) => `${n} hostname${n === 1 ? "" : "s"}`}
        />
      )}

      {loading ? (
        <Spinner label="Loading subdomain intelligence…" />
      ) : items.length === 0 ? (
        <EmptyState icon={Network} title="No subdomains discovered yet">
          Run a <span className="font-medium text-slate-200">Full Passive Recon</span> or{" "}
          <span className="font-medium text-slate-200">Infrastructure Discovery</span> scan against a domain — passive
          enumeration (crt.sh, subfinder, amass, assetfinder) resolves discovered hostnames and flags wildcard DNS matches.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-4">
            <StatCard label="Subdomains" value={stats.total} icon={Network} hint="unique hostnames (selected scan)" />
            <StatCard label="Resolved" value={stats.resolved} icon={Network} hint="live in DNS (A / AAAA)" />
            <StatCard label="Unresolved" value={stats.unresolved} icon={Network} hint="nxdomain / nodata / error" />
            <StatCard label="Wildcard matches" value={stats.wildcard} icon={Network} hint="resolve only to wildcard IPs" />
          </div>

          <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
            <div className="relative min-w-[220px] max-w-md flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                className="input pl-8"
                placeholder="Filter by hostname, IP, CNAME, source or DNS status…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(["all", "resolved", "unresolved", "wildcard"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setStatusFilter(f)}
                  className={`chip border ${
                    statusFilter === f
                      ? "border-blue-500/50 bg-blue-500/15 text-blue-200"
                      : "border-line bg-navy-900/60 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {f}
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
                  <th>Subdomain</th>
                  <th>DNS Status</th>
                  <th>IP Address</th>
                  <th>CNAME</th>
                  <th>Discovery Source</th>
                  <th>First Seen</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((i) => (
                  <tr key={i.hostname}>
                    <td className="align-top">
                      <div className="font-mono text-[12px] text-slate-100">{i.hostname}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
                        <Link to={`/scans/${i.scan_id}`} className="text-blue-300 hover:text-blue-200">
                          scan #{i.scan_id}
                        </Link>
                        {i.target && <span>· {i.target}</span>}
                        {i.is_wildcard && (
                          <span className="chip border-amber-500/40 bg-amber-500/10 text-amber-300">wildcard</span>
                        )}
                      </div>
                    </td>
                    <td className="align-top">
                      <span
                        className={`chip border ${DNS_TONE[i.dns_status ?? ""] ?? "border-slate-500/40 bg-slate-500/10 text-slate-400"}`}
                      >
                        {i.dns_status ?? "unknown"}
                      </span>
                    </td>
                    <td className="align-top">
                      {i.ip_addresses.length === 0 ? (
                        <span className="text-slate-500">—</span>
                      ) : (
                        <ul className="space-y-0.5 font-mono text-[11px] text-slate-300">
                          {i.ip_addresses.map((ip) => <li key={ip}>{ip}</li>)}
                        </ul>
                      )}
                    </td>
                    <td className="align-top">
                      {i.cname.length === 0 ? (
                        <span className="text-slate-500">—</span>
                      ) : (
                        <ul className="space-y-0.5 font-mono text-[11px] text-slate-300">
                          {i.cname.map((c) => <li key={c} className="break-all">{c}</li>)}
                        </ul>
                      )}
                    </td>
                    <td className="align-top">
                      <div className="flex max-w-[180px] flex-wrap gap-1">
                        {i.discovery_sources.length === 0 ? (
                          <span className="text-slate-500">—</span>
                        ) : (
                          i.discovery_sources.map((s) => (
                            <span key={s} className="chip border-line bg-navy-900/60 text-[11px] text-slate-300">
                              {s}
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                    <td className="whitespace-nowrap align-top text-[12px] text-slate-400">{fmtTime(i.first_seen_at)}</td>
                    <td className="whitespace-nowrap align-top text-[12px] text-slate-400">{fmtTime(i.last_seen_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            DNS answers come from the system resolver at scan time. Hostnames flagged “wildcard” resolve only to the
            zone&apos;s wildcard addresses — they are not confirmed distinct assets. Out-of-scope names returned by a
            source are kept in raw source evidence only.
          </p>
        </>
      )}
    </>
  );
}
