import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Check,
  Copy,
  Download,
  Eye,
  Link2,
  PlusCircle,
  RefreshCw,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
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

const REL_DESCRIPTIONS: Record<string, string> = {
  all: "All external names/ASNs derived from this scan's stored DNS, RDAP, CDN, TLS and ASN evidence.",
  nameserver_domain: "Authoritative nameserver hostnames reduced to their base domain — often reveals the DNS provider.",
  mail_exchange_domain: "MX exchange hostnames reduced to their base domain — often reveals the email/mail security provider.",
  cname_target: "CNAME destinations seen on subdomains or CDN detections — can indicate SaaS/CDN hosting or a dangling DNS target.",
  certificate_san: "Subject Alternative Names on certificates presented in the scan that fall outside the target scope.",
  srv_target_domain: "Target hostnames from SRV records, reduced to their base domain.",
  ip_network: "Autonomous System Numbers owning the IP addresses analysed during the scan.",
};

const REL_FILTERS = [
  "all",
  "nameserver_domain",
  "mail_exchange_domain",
  "cname_target",
  "certificate_san",
  "srv_target_domain",
  "ip_network",
] as const;

type RelFilter = (typeof REL_FILTERS)[number];

function evidenceLines(ev: Record<string, unknown>): string[] {
  const e = ev ?? {};
  const out: string[] = [];
  const hosts = e.hosts;
  if (Array.isArray(hosts) && hosts.length > 0) {
    out.push(`hosts: ${hosts.slice(0, 3).join(", ")}${hosts.length > 3 ? ` +${hosts.length - 3}` : ""}`);
  }
  if (typeof e.presented_for === "string" && e.presented_for) out.push(`presented for: ${e.presented_for}`);
  if (typeof e.san === "string" && e.san) out.push(`SAN: ${e.san}`);
  if (typeof e.hostname === "string" && e.hostname) out.push(`host: ${e.hostname}`);
  if (typeof e.provider === "string" && e.provider) out.push(`provider: ${e.provider}`);
  if (typeof e.as_name === "string" && e.as_name) out.push(`AS name: ${e.as_name}`);
  const prefixes = e.prefixes;
  if (Array.isArray(prefixes) && prefixes.length > 0) out.push(`prefix: ${prefixes.slice(0, 2).join(", ")}`);
  if (typeof e.country === "string" && e.country) out.push(`country: ${e.country}`);
  const ips = e.ips;
  if (Array.isArray(ips) && ips.length > 0) {
    out.push(`seen on: ${ips.slice(0, 3).join(", ")}${ips.length > 3 ? ` +${ips.length - 3}` : ""}`);
  }
  if (typeof e.issuer === "string" && e.issuer) {
    const m = e.issuer.match(/commonName=([^,]+)/);
    out.push(`issuer: ${(m ? m[1] : e.issuer).trim()}`);
  }
  return out.length > 0 ? out : ["relationship stored in evidence"];
}

function relTone(rel: string | null): string {
  switch (rel) {
    case "nameserver_domain":
    case "mail_exchange_domain":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-300";
    case "cname_target":
      return "border-sky-500/40 bg-sky-500/10 text-sky-300";
    case "certificate_san":
      return "border-amber-500/40 bg-amber-500/10 text-amber-300";
    case "srv_target_domain":
      return "border-cyan-500/40 bg-cyan-500/10 text-cyan-300";
    case "ip_network":
      return "border-violet-500/40 bg-violet-500/10 text-violet-300";
    default:
      return "border-slate-500/40 bg-slate-500/10 text-slate-400";
  }
}

function confidenceTone(confidence: string): string {
  return confidence === "high"
    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
    : "border-amber-500/40 bg-amber-500/10 text-amber-300";
}

function prettyKey(key: string): string {
  const special: Record<string, string> = {
    record_type: "Record type",
    query_name: "Query name",
    presented_for: "Presented for",
    as_name: "AS name",
    also_seen: "Also seen",
    ssl: "SSL",
  };
  return special[key] ?? key.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function EvidenceValue({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") {
    return <span className="text-slate-500">—</span>;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return <span className="text-slate-500">—</span>;
    return (
      <span className="flex flex-wrap gap-1">
        {value.map((v, idx) => (
          <span
            key={`${String(v)}-${idx}`}
            className="break-all rounded border border-line bg-navy-950/60 px-1.5 py-0.5 font-mono text-[10.5px] text-slate-300"
          >
            {typeof v === "object" ? JSON.stringify(v) : String(v)}
          </span>
        ))}
      </span>
    );
  }
  if (typeof value === "object") {
    return (
      <pre className="overflow-x-auto rounded bg-navy-950/60 p-2 font-mono text-[10.5px] text-slate-300">
        {JSON.stringify(value, null, 2)}
      </pre>
    );
  }
  return <span className="break-all font-mono text-[11px] text-slate-200">{String(value)}</span>;
}

function RelatedAssetDetails({
  row,
  copied,
  onCopy,
  onClose,
}: {
  row: RelatedAssetSnapshot;
  copied: boolean;
  onCopy: () => void;
  onClose: () => void;
}) {
  const ev = row.evidence ?? {};
  const hosts = Array.isArray(ev.hosts) ? ev.hosts.length : 0;
  const ips = Array.isArray(ev.ips) ? ev.ips.length : 0;
  const prefixes = Array.isArray(ev.prefixes) ? ev.prefixes.length : 0;
  const relLabel = row.relationship_type ? (REL_LABELS[row.relationship_type] ?? row.relationship_type) : "related asset";
  const relationDescription = row.relationship_type
    ? (REL_DESCRIPTIONS[row.relationship_type] ?? "Evidence-backed relationship from this scan.")
    : "Evidence-backed relationship from this scan.";

  return (
    <div className="card mb-4 border-blue-500/30 p-4">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">
            Related asset details
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <span className="break-all font-mono text-base font-semibold text-slate-100">{row.asset}</span>
            <button
              type="button"
              className="btn px-2 py-1 text-[10px]"
              onClick={onCopy}
              title="Copy asset value"
              aria-label="Copy asset value"
            >
              {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            <span className={`chip border text-[11px] ${relTone(row.relationship_type)}`}>{relLabel}</span>
            <span className={`chip border text-[11px] ${confidenceTone(row.confidence)}`}>
              {row.confidence} confidence
            </span>
            {row.asset_type && (
              <span className="chip border border-line bg-navy-900/60 text-[11px] text-slate-300">
                type: {row.asset_type}
              </span>
            )}
            {hosts > 0 && (
              <span className="chip border border-line bg-navy-900/60 text-[11px] text-slate-300">
                {hosts} host{hosts === 1 ? "" : "s"}
              </span>
            )}
            {ips > 0 && (
              <span className="chip border border-line bg-navy-900/60 text-[11px] text-slate-300">
                {ips} IP{ips === 1 ? "" : "s"}
              </span>
            )}
            {prefixes > 0 && (
              <span className="chip border border-line bg-navy-900/60 text-[11px] text-slate-300">
                {prefixes} prefix{prefixes === 1 ? "" : "es"}
              </span>
            )}
          </div>
        </div>
        <button
          type="button"
          className="rounded-md p-1 text-slate-500 hover:bg-white/5 hover:text-slate-200"
          onClick={onClose}
          title="Close related asset details"
          aria-label="Close related asset details"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-lg border border-line bg-navy-900/40 p-3">
          <div className="label">Relationship</div>
          <div className="mt-1 text-[12px] leading-relaxed text-slate-300">{relationDescription}</div>
        </div>
        <div className="rounded-lg border border-line bg-navy-900/40 p-3">
          <div className="label">Target</div>
          <div className="mt-1 break-all font-mono text-[12px] text-slate-200">{row.target ?? "—"}</div>
          <div className="mt-1 text-[11px] text-slate-500">
            <Link to={`/scans/${row.scan_id}`} className="text-blue-300 hover:text-blue-200">
              open scan #{row.scan_id}
            </Link>
          </div>
        </div>
        <div className="rounded-lg border border-line bg-navy-900/40 p-3">
          <div className="label">Discovery source</div>
          <div className="mt-1 break-all text-[12px] text-slate-300">{row.discovery_source ?? "—"}</div>
          <div className="mt-1 text-[11px] text-slate-500">passive evidence only</div>
        </div>
        <div className="rounded-lg border border-line bg-navy-900/40 p-3">
          <div className="label">Collected</div>
          <div className="mt-1 text-[12px] text-slate-300">{fmtTime(row.collected_at)}</div>
          <div className="mt-1 text-[11px] text-slate-500">
            {row.confidence === "high"
              ? "Direct record/fact from stored scan data"
              : "Base domain derived from a hostname"}
          </div>
        </div>
      </div>

      <div className="mb-2 text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">
        Evidence ({Object.keys(ev).length} field{Object.keys(ev).length === 1 ? "" : "s"})
      </div>
      {Object.keys(ev).length === 0 ? (
        <p className="mb-3 text-[12px] text-slate-500">No structured evidence payload stored for this relationship.</p>
      ) : (
        <dl className="mb-4 grid gap-x-4 gap-y-2 rounded-lg border border-line bg-navy-950/40 p-3 text-[12px] sm:grid-cols-[150px_minmax(0,1fr)]">
          {Object.entries(ev).map(([key, value]) => (
            <div key={key} className="contents">
              <dt className="text-slate-500">{prettyKey(key)}</dt>
              <dd className="min-w-0 text-slate-300">
                <EvidenceValue value={value} />
              </dd>
            </div>
          ))}
        </dl>
      )}

      <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/5 p-3 text-[11px] leading-relaxed text-amber-200/80">
        <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" />
        <span>
          This relationship is evidence-backed but does <strong>not</strong> prove ownership or authorization.
          Confirm scope and ownership before testing, contacting, or adding <span className="font-mono">{row.asset}</span> to an engagement.
        </span>
      </div>
    </div>
  );
}

export default function RelatedAssetsIntelPage() {
  const { items, options, selected, setSelected, loading, error, refresh } =
    useIntelScanResults<RelatedAssetSnapshot>(
      () => api.intelRelated(),
      (scanId) => api.intelRelated(scanId),
      () => api.intelScanOptions("related"),
    );
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<RelFilter>("all");
  const [confidenceFilter, setConfidenceFilter] = useState<"all" | "high" | "medium">("all");
  const [selectedRowId, setSelectedRowId] = useState<number | null>(null);
  const [copiedId, setCopiedId] = useState<number | null>(null);
  const detailRef = useRef<HTMLDivElement | null>(null);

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
      srv: count("srv_target_domain"),
      asn: count("ip_network"),
      high: items.filter((i) => i.confidence === "high").length,
      medium: items.filter((i) => i.confidence === "medium").length,
    };
  }, [items]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((i) => {
      if (filter !== "all" && i.relationship_type !== filter) return false;
      if (confidenceFilter !== "all" && i.confidence !== confidenceFilter) return false;
      if (!q) return true;
      return (
        i.asset.toLowerCase().includes(q) ||
        (i.asset_type ?? "").toLowerCase().includes(q) ||
        (i.relationship_type ?? "").toLowerCase().includes(q) ||
        (i.relationship_type ? (REL_LABELS[i.relationship_type] ?? "") : "").toLowerCase().includes(q) ||
        (i.discovery_source ?? "").toLowerCase().includes(q) ||
        (i.target ?? "").toLowerCase().includes(q) ||
        String(i.confidence ?? "").toLowerCase().includes(q) ||
        JSON.stringify(i.evidence ?? {}).toLowerCase().includes(q)
      );
    });
  }, [items, query, filter, confidenceFilter]);

  const selectedRow = useMemo(
    () => items.find((i) => i.id === selectedRowId) ?? null,
    [items, selectedRowId],
  );

  useEffect(() => {
    if (selectedRowId !== null) {
      detailRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }, [selectedRowId]);

  const copyAsset = (row: RelatedAssetSnapshot) => {
    if (!navigator.clipboard) return;
    navigator.clipboard
      .writeText(row.asset)
      .then(() => {
        setCopiedId(row.id);
        window.setTimeout(() => setCopiedId((cur) => (cur === row.id ? null : cur)), 1600);
      })
      .catch(() => undefined);
  };

  const clearFilters = () => {
    setQuery("");
    setFilter("all");
    setConfidenceFilter("all");
  };

  const exportCsv = () => {
    const header = [
      "asset", "asset_type", "relationship_type", "confidence", "discovery_source",
      "target", "scan_id", "collected_at", "evidence",
    ];
    const lines = [header.join(",")];
    for (const i of filtered) {
      lines.push([
        i.asset, i.asset_type ?? "", i.relationship_type ?? "", i.confidence,
        i.discovery_source ?? "", i.target ?? "", i.scan_id, i.collected_at ?? "",
        JSON.stringify(i.evidence ?? {}),
      ].map(csvEscape).join(","));
    }
    downloadBlob("reconx-related-assets.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
  };

  const exportJson = () => downloadBlob("reconx-related-assets.json", JSON.stringify({ items: filtered }, null, 2), "application/json");
  const hasActiveFilters = query.trim() !== "" || filter !== "all" || confidenceFilter !== "all";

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
          onChange={(scanId) => {
            setSelected(scanId);
            setSelectedRowId(null);
          }}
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
          <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
            <StatCard label="Assets" value={stats.distinct} icon={Link2} hint="distinct assets (selected scan)" />
            <StatCard label="Nameserver domains" value={stats.ns} icon={Link2} hint="base domains of NS hosts" />
            <StatCard label="Mail domains" value={stats.mail} icon={Link2} hint="base domains of MX exchanges" />
            <StatCard label="CNAME targets" value={stats.cname} icon={Link2} hint="CDN + subdomain CNAME targets" />
            <StatCard label="Certificate SANs" value={stats.cert} icon={Link2} hint="external names on certificates" />
            <StatCard label="SRV targets" value={stats.srv} icon={Link2} hint="base domains of SRV hostnames" />
            <StatCard label="ASNs" value={stats.asn} icon={Link2} hint="ASNs of analysed IPs" />
          </div>

          <div className="card mb-4 p-4">
            <div className="flex flex-wrap items-center gap-3">
              <div className="relative min-w-[240px] max-w-md flex-1">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                <input
                  className="input pl-8"
                  placeholder="Search asset, relationship, source, evidence, target…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  aria-label="Search related assets"
                />
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-slate-500">Confidence:</span>
                {(["all", "high", "medium"] as const).map((c) => {
                  const count = c === "all" ? items.length : stats[c];
                  return (
                    <button
                      key={c}
                      type="button"
                      onClick={() => setConfidenceFilter(c)}
                      aria-pressed={confidenceFilter === c}
                      className={`chip border ${
                        confidenceFilter === c
                          ? "border-blue-500/50 bg-blue-500/15 text-blue-200"
                          : "border-line bg-navy-900/60 text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      {c} ({count})
                    </button>
                  );
                })}
              </div>
              <span className="ml-auto text-[12px] text-slate-500">
                {filtered.length} of {items.length} row{items.length === 1 ? "" : "s"}
              </span>
            </div>

            <div className="mt-3 flex flex-wrap gap-1.5">
              {REL_FILTERS.map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setFilter(f)}
                  aria-pressed={filter === f}
                  className={`chip border ${
                    filter === f
                      ? "border-blue-500/50 bg-blue-500/15 text-blue-200"
                      : "border-line bg-navy-900/60 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {f === "all" ? "all" : (REL_LABELS[f] ?? f).replace(" domain", "")}
                </button>
              ))}
              {hasActiveFilters && (
                <button type="button" className="btn px-2.5 py-1 text-[11px]" onClick={clearFilters}>
                  Clear filters
                </button>
              )}
            </div>
            <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
              <span className="font-medium text-slate-400">Relationship:</span>{" "}
              {REL_DESCRIPTIONS[filter] ?? REL_DESCRIPTIONS.all}
            </p>
          </div>

          {selectedRow && (
            <div ref={detailRef}>
              <RelatedAssetDetails
                row={selectedRow}
                copied={copiedId === selectedRow.id}
                onCopy={() => copyAsset(selectedRow)}
                onClose={() => setSelectedRowId(null)}
              />
            </div>
          )}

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
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={10} className="py-8 text-center text-[12px] text-slate-500">
                      No related assets match the current search/filters.{" "}
                      <button type="button" className="text-blue-300 hover:text-blue-200" onClick={clearFilters}>
                        Clear filters
                      </button>
                    </td>
                  </tr>
                ) : (
                  filtered.map((i) => (
                    <tr
                      key={i.id}
                      className={selectedRowId === i.id ? "cursor-pointer bg-blue-500/10" : "cursor-pointer"}
                      onClick={() => setSelectedRowId(i.id)}
                    >
                      <td className="min-w-[170px] align-top">
                        <div className="break-words font-mono text-[12px] text-slate-100">{i.asset}</div>
                        {selectedRowId === i.id && (
                          <span className="mt-1 inline-block text-[10px] text-blue-300">selected</span>
                        )}
                      </td>
                      <td className="align-top">
                        <span className="chip border border-line bg-navy-900/60 text-[11px] text-slate-300">
                          {i.asset_type ?? "—"}
                        </span>
                      </td>
                      <td className="align-top">
                        <span className={`chip border text-[11px] ${relTone(i.relationship_type)}`}>
                          {i.relationship_type ? (REL_LABELS[i.relationship_type] ?? i.relationship_type) : "—"}
                        </span>
                      </td>
                      <td className="align-top">
                        <span className={`chip border text-[11px] ${confidenceTone(i.confidence)}`}>{i.confidence}</span>
                      </td>
                      <td className="align-top break-all text-[11px] text-slate-400">{i.discovery_source ?? "—"}</td>
                      <td className="align-top">
                        <ul className="max-w-[270px] space-y-0.5 text-[11px] text-slate-400">
                          {evidenceLines(i.evidence).slice(0, 4).map((line, idx) => (
                            <li key={idx} className="break-words">{line}</li>
                          ))}
                        </ul>
                      </td>
                      <td className="align-top break-all text-[11px] text-slate-300">{i.target ?? "—"}</td>
                      <td className="align-top">
                        <Link
                          to={`/scans/${i.scan_id}`}
                          className="text-[12px] text-blue-300 hover:text-blue-200"
                          onClick={(e) => e.stopPropagation()}
                        >
                          scan #{i.scan_id}
                        </Link>
                      </td>
                      <td className="whitespace-nowrap align-top text-[11px] text-slate-500">{fmtTime(i.collected_at)}</td>
                      <td className="align-top">
                        <button
                          type="button"
                          className="btn px-2 py-1 text-[11px]"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedRowId(i.id);
                          }}
                          aria-label={`View details for ${i.asset}`}
                        >
                          <Eye className="h-3 w-3" /> Details
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            Derived passively from stored evidence only (DNS records, RDAP nameservers, CDN/subdomain CNAMEs, certificate SANs,
            SRV targets, ASNs). Confidence “high” = direct record fact; “medium” = base domain derived from a hostname.
            A relationship does not imply ownership — review before including an asset in scope.
          </p>
        </>
      )}
    </>
  );
}
