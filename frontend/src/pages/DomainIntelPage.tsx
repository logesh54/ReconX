import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  ExternalLink,
  Globe,
  PlusCircle,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { api } from "../api";
import type { DomainSnapshot } from "../types";
import { EmptyState, ErrorBox, PageHeader, Spinner, fmtTime } from "../components/ui";
import { TargetScanSelect, useIntelScanResults } from "../components/TargetScanSelect";

function shortDate(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "2-digit" });
}

function expiresHint(iso: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const days = Math.round((d.getTime() - Date.now()) / 86400000);
  return days >= 0 ? `in ${days} d` : `${-days} d ago`;
}

export default function DomainIntelPage() {
  const { items, options, selected, setSelected, loading, error, refresh } =
    useIntelScanResults<DomainSnapshot>(
      () => api.intelDomain(),
      (scanId) => api.intelDomain(scanId),
      () => api.intelScanOptions("domain"),
    );
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (d) =>
        d.name.toLowerCase().includes(q) ||
        (d.registrar ?? "").toLowerCase().includes(q) ||
        d.nameservers.some((n) => n.toLowerCase().includes(q)),
    );
  }, [items, query]);

  return (
    <>
      <PageHeader
        title="Domain Intelligence"
        subtitle="RDAP registration data per domain: registrar, key dates, statuses, nameservers and DNSSEC indicators."
      >
        <button type="button" className="btn" onClick={refresh}>
          <RefreshCw className="h-4 w-4" /> Refresh
        </button>
        <Link to="/scan/new" className="btn btn-primary">
          <PlusCircle className="h-4 w-4" /> New Reconnaissance
        </Link>
      </PageHeader>

      {error && <div className="mb-4"><ErrorBox message={error} /></div>}

      {options.length > 0 && (
        <TargetScanSelect
          id="domain-target"
          options={options}
          selected={selected}
          onChange={setSelected}
          countLabel={(n) => `${n} domain${n === 1 ? "" : "s"}`}
        />
      )}

      {loading ? (
        <Spinner label="Loading domain intelligence…" />
      ) : items.length === 0 ? (
        <EmptyState icon={Globe} title="No domain intelligence yet">
          Run a <span className="font-medium text-slate-200">Quick Recon</span> or{" "}
          <span className="font-medium text-slate-200">Domain Intelligence</span> scan against a domain —
          RDAP registration data (registrar, dates, statuses, nameservers) will appear here with its source.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
            <div className="relative flex-1 min-w-[220px] max-w-md">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                className="input pl-8"
                placeholder="Filter by domain, registrar or nameserver…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <span className="ml-auto text-[12px] text-slate-500">
              {filtered.length} of {items.length} domain{items.length === 1 ? "" : "s"} · selected target scan
            </span>
          </div>

          <div className="card overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Registrar</th>
                  <th>Registered</th>
                  <th>Updated</th>
                  <th>Expires</th>
                  <th>DNSSEC</th>
                  <th>Statuses</th>
                  <th>Nameservers</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((d) => (
                  <tr key={d.id}>
                    <td className="align-top">
                      <div className="font-medium text-slate-100">{d.name}</div>
                      <Link to={`/scans/${d.scan_id}`} className="text-[11px] text-blue-300 hover:text-blue-200">
                        scan #{d.scan_id}
                      </Link>
                    </td>
                    <td className="align-top">
                      <div className="max-w-[180px] text-slate-200">{d.registrar ?? "—"}</div>
                      {d.registrar_iana_id && (
                        <div className="text-[11px] text-slate-500">IANA ID {d.registrar_iana_id}</div>
                      )}
                      {d.redacted && (
                        <span className="chip mt-1 border-amber-500/40 bg-amber-500/10 text-amber-300">
                          <ShieldAlert className="h-3 w-3" /> redacted / partial
                        </span>
                      )}
                    </td>
                    <td className="whitespace-nowrap align-top text-slate-300" title={d.created_date ?? ""}>
                      {shortDate(d.created_date)}
                    </td>
                    <td className="whitespace-nowrap align-top text-slate-300" title={d.updated_date ?? ""}>
                      {shortDate(d.updated_date)}
                    </td>
                    <td className="whitespace-nowrap align-top text-slate-300" title={d.expiration_date ?? ""}>
                      {shortDate(d.expiration_date)}
                      {d.expiration_date && (
                        <div className="text-[11px] text-slate-500">{expiresHint(d.expiration_date)}</div>
                      )}
                    </td>
                    <td className="align-top">
                      {d.dnssec === true ? (
                        <span className="chip border-emerald-500/40 bg-emerald-500/10 text-emerald-300">
                          <ShieldCheck className="h-3 w-3" /> enabled
                        </span>
                      ) : d.dnssec === false ? (
                        <span className="chip border-slate-500/40 bg-slate-500/10 text-slate-400">not signed</span>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="align-top">
                      <div className="flex max-w-[220px] flex-wrap gap-1">
                        {d.statuses.length === 0 ? (
                          <span className="text-slate-500">—</span>
                        ) : (
                          d.statuses.slice(0, 3).map((s) => (
                            <span key={s} className="chip border-line bg-navy-900/60 text-slate-300">{s}</span>
                          ))
                        )}
                        {d.statuses.length > 3 && (
                          <span className="text-[11px] text-slate-500" title={d.statuses.join(", ")}>
                            +{d.statuses.length - 3} more
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="align-top">
                      {d.nameservers.length === 0 ? (
                        <span className="text-slate-500">—</span>
                      ) : (
                        <ul className="space-y-0.5 font-mono text-[11px] text-slate-300">
                          {d.nameservers.map((n) => <li key={n}>{n}</li>)}
                        </ul>
                      )}
                    </td>
                    <td className="align-top">
                      <div className="text-[11px] text-slate-500">
                        {d.source_url ? (
                          <a
                            className="inline-flex items-center gap-1 text-blue-300 hover:text-blue-200"
                            href={d.source_url}
                            target="_blank"
                            rel="noreferrer"
                            title={d.source_url}
                          >
                            RDAP <ExternalLink className="h-3 w-3" />
                          </a>
                        ) : (
                          "RDAP"
                        )}
                      </div>
                      <div className="whitespace-nowrap text-[11px] text-slate-500">{fmtTime(d.fetched_at)}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            Missing values are shown as “—” (not guessed). A redacted/partial badge means the registry did not
            return the core registration facts.
          </p>
        </>
      )}
    </>
  );
}
