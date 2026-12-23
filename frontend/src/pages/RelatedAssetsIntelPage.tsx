import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Download, Link2, PlusCircle, RefreshCw, Search } from "lucide-react";
import { api } from "../api";
import type { RelatedAssetSnapshot } from "../types";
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

const REL_LABELS: Record<string, string> = {
  nameserver_domain: "nameserver domain",
  mail_exchange_domain: "mail exchange domain",
  cname_target: "CNAME target",
  certificate_san: "certificate SAN",
  srv_target_domain: "SRV target domain",
  ip_network: "ASN",
};

const REL_FILTERS = ["all", "nameserver_domain", "mail_exchange_domain", "cname_target",
  "certificate_san", "ip_network"] as const;

function evidenceLines(ev: Record<string, unknown>): string[] {
  const e = ev ?? {};
  const out: string[] = [];
  const hosts = e.hosts;
  if (Array.isArray(hosts) && hosts.length > 0) out.push(`hosts: ${hosts.slice(0, 3).join(", ")}${hosts.length > 3 ? ` +${hosts.length - 3}` : ""}`);
  if (typeof e.presented_for === "string" && e.presented_for) out.push(`presented for: ${e.presented_for}`);
  if (typeof e.san === "string" && e.san) out.push(`SAN: ${e.san}`);
  if (typeof e.hostname === "string" && e.hostname) out.push(`host: ${e.hostname}`);
  if (typeof e.provider === "string" && e.provider) out.push(`provider: ${e.provider}`);
  if (typeof e.as_name === "string" && e.as_name) out.push(`AS name: ${e.as_name}`);
  const prefixes = e.prefixes;
  if (Array.isArray(prefixes) && prefixes.length > 0) out.push(`prefix: ${prefixes.slice(0, 2).join(", ")}`);
  if (typeof e.country === "string" && e.country) out.push(`country: ${e.country}`);
  const ips = e.ips;
  if (Array.isArray(ips) && ips.length > 0) out.push(`seen on: ${ips.slice(0, 3).join(", ")}${ips.length > 3 ? ` +${ips.length - 3}` : ""}`);
  if (typeof e.issuer === "string" && e.issuer) {
    const m = e.issuer.match(/commonName=([^,]+)/);
    out.push(`issuer: ${(m ? m[1] : e.issuer).trim()}`);
  }
  return out.length > 0 ? out : ["relationship stored in evidence"];
}

function relTone(rel: string | null): string {
  switch (rel) {
    case "nameserver_domain":
    case "mail_exchange_domain": return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300";
    case "cname_target": return "border-sky-500/40 bg-sky-500/10 text-sky-300";
    case "certificate_san": return "border-amber-500/40 bg-amber-500/10 text-amber-300";
    case "ip_network": return "border-violet-500/40 bg-violet-500/10 text-violet-300";
    default: return "border-slate-500/40 bg-slate-500/10 text-slate-400";
  }
}

export default function RelatedAssetsIntelPage() {
  const { items, options, selected, setSelected, loading, error, refresh } =
    useIntelScanResults<RelatedAssetSnapshot>(
      () => api.intelRelated(),
      (scanId) => api.intelRelated(scanId),
    );
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<typeof REL_FILTERS[number]>("all");

  const stats = useMemo(() => {
    const distinctAssets = new Set(items.map((i) => i.asset.toLowerCase()));
    const count = (rel: string) => items.filter((i) => i.relationship_type === rel).length;
    return {
      rows: items.length,
      distinct: distinctAssets.size,
      ns: count("nameserver_domain"),
      mail: count("mail_exchange_domain"),
      cname: count("cname_target"),
      cert: count("certificate_san"),
      asn: count("ip_network"),
    };
  }, [items]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((i) => {
      if (filter !== "all" && i.relationship_type !== filter) return false;
      if (!q) return true;
      return (
        i.asset.toLowerCase().includes(q) ||
        (i.asset_type ?? "").toLowerCase().includes(q) ||
        (i.relationship_type ?? "").toLowerCase().includes(q) ||
        (i.discovery_source ?? "").toLowerCase().includes(q) ||
        (i.target ?? "").toLowerCase().includes(q)
      );
    });
  }, [items, query, filter]);

  const exportCsv = () => {
    const header = ["asset", "asset_type", "relationship_type", "confidence", "discovery_source", "target", "scan_id", "collected_at"];
    const lines = [header.join(",")];
    for (const i of filtered) {
      lines.push([i.asset, i.asset_type ?? "", i.relationship_type ?? "", i.confidence, i.discovery_source ?? "",
        i.target ?? "", i.scan_id, i.collected_at ?? ""].map(csvEscape).join(","));
    }
    downloadBlob("reconx-related-assets.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
  };

  const exportJson = () => downloadBlob("reconx-related-assets.json", JSON.stringify({ items: filtered }, null, 2), "application/json");

  return (
    <>
      <PageHeader
        title="Related Assets"
        subtitle="External nameserver/mail/CNAME domains, certificate SANs and ASNs derived passively from stored scan evidence — relationships do not imply ownership."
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
          id="related-target"
          options={options}
          selected={selected}
          onChange={setSelected}
          countLabel={(n) => `${n} related asset${n === 1 ? "" : "s"}`}
        />
      )}

      {loading ? (
        <Spinner label="Loading related assets…" />
      ) : items.length === 0 ? (
        <EmptyState icon={Link2} title="No related assets derived yet">
          Run a passive <span className="font-medium text-slate-200">Domain Intelligence</span> or{" "}
          <span className="font-medium text-slate-200">Full Passive Recon</span> scan (or a custom scan including Related
          Assets). The module derives nameserver/mail/CNAME domains, external certificate SANs and ASNs from the scan's own
          DNS, RDAP, CDN, TLS and ASN evidence — it makes no new network requests.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
            <StatCard label="Assets" value={stats.distinct} icon={Link2} hint="distinct assets (selected scan)" />
            <StatCard label="Nameserver domains" value={stats.ns} icon={Link2} hint="base domains of NS hosts" />
            <StatCard label="Mail domains" value={stats.mail} icon={Link2} hint="base domains of MX exchanges" />
            <StatCard label="CNAME targets" value={stats.cname} icon={Link2} hint="CDN + subdomain CNAME targets" />
            <StatCard label="Certificate SANs" value={stats.cert} icon={Link2} hint="external names on certificates" />
            <StatCard label="ASNs" value={stats.asn} icon={Link2} hint="ASNs of analysed IPs" />
          </div>

          <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
            <div className="relative min-w-[220px] max-w-md flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                className="input pl-8"
                placeholder="Filter by asset, relationship, source or target…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {REL_FILTERS.map((f) => (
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
                  {f === "all" ? "all" : (REL_LABELS[f] ?? f).replace(" domain", "")}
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
                  <th>Asset</th>
                  <th>Type</th>
                  <th>Relationship</th>
                  <th>Confidence</th>
                  <th>Source</th>
                  <th>Evidence</th>
                  <th>Target</th>
                  <th>Scan</th>
                  <th>Collected</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((i) => (
                  <tr key={i.id}>
                    <td className="min-w-[170px] align-top">
                      <div className="break-words font-mono text-[12px] text-slate-100">{i.asset}</div>
                    </td>
                    <td className="align-top">
                      <span className="chip border-line bg-navy-900/60 text-[11px] text-slate-300">{i.asset_type ?? "—"}</span>
                    </td>
                    <td className="align-top">
                      <span className={`chip border text-[11px] ${relTone(i.relationship_type)}`}>
                        {i.relationship_type ? (REL_LABELS[i.relationship_type] ?? i.relationship_type) : "—"}
                      </span>
                    </td>
                    <td className="align-top">
                      <span className={`chip border text-[11px] ${
                        i.confidence === "high"
                          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                          : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                      }`}>
                        {i.confidence}
                      </span>
                    </td>
                    <td className="align-top break-all text-[11px] text-slate-400">{i.discovery_source ?? "—"}</td>
                    <td className="align-top">
                      <ul className="max-w-[270px] space-y-0.5 text-[11px] text-slate-400">
                        {evidenceLines(i.evidence).map((line, idx) => (
                          <li key={idx} className="break-words">{line}</li>
                        ))}
                      </ul>
                    </td>
                    <td className="align-top break-all text-[11px] text-slate-300">{i.target ?? "—"}</td>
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
            Derived passively from stored evidence only (DNS records, RDAP nameservers, CDN/subdomain CNAMEs, certificate SANs,
            ASNs). Confidence “high” = direct record fact; “medium” = base domain derived from a hostname. A relationship
            does not imply ownership — review before including an asset in scope.
          </p>
        </>
      )}
    </>
  );
}
