import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ArrowRight, GitCompare, RefreshCw } from "lucide-react";
import { api } from "../api";
import type { CompareCategory, CompareResult, Scan } from "../types";
import { EmptyState, ErrorBox, PageHeader, Spinner, fmtTime } from "../components/ui";

const CATEGORY_LABELS: [string, string][] = [
  ["subdomains", "Subdomains"],
  ["dns_records", "DNS records"],
  ["ip_addresses", "IP addresses"],
  ["asns", "ASNs"],
  ["technologies", "Technologies"],
  ["cdn", "CDN indicators"],
  ["waf", "WAF indicators"],
  ["security_headers", "Security headers assessment"],
  ["tls_certificates", "TLS certificates"],
  ["http_headers", "HTTP security headers"],
  ["open_ports", "Open ports"],
  ["related_assets", "Related assets"],
  ["email_security", "Email security"],
  ["findings", "Findings"],
];

const REL_LABELS: Record<string, string> = {
  subdomains: "Subdomain",
  dns_records: "DNS record",
  ip_addresses: "IP",
  asns: "ASN",
  technologies: "Technology",
  cdn: "CDN",
  waf: "WAF",
  security_headers: "Security header",
  tls_certificates: "Certificate",
  http_headers: "Host",
  open_ports: "Port",
  related_assets: "Related asset",
  email_security: "Domain",
  findings: "Finding",
};

function shortValue(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string") return v.length > 140 ? `${v.slice(0, 139)}…` : v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  const text = JSON.stringify(v);
  return text.length > 140 ? `${text.slice(0, 139)}…` : text;
}

function itemHeadline(cat: string, item: Record<string, unknown>): string {
  const key = String(item.key ?? "");
  if (key) return key;
  const str = (k: string) => (typeof item[k] === "string" ? String(item[k]) : "");
  switch (cat) {
    case "findings": return `${str("module")}: ${str("title")}`.trim();
    case "subdomains": return str("hostname");
    case "dns_records": return `${str("record_type")} ${str("name")}`.trim();
    case "ip_addresses": return str("ip");
    case "asns": return str("asn");
    case "technologies": return `${str("name")} ${str("version")}`.trim();
    case "cdn": return str("hostname");
    case "waf": return str("url");
    case "security_headers": return `${str("scheme")}://${str("hostname")} · ${str("header_label") || str("header_name")}`;
    case "tls_certificates": return str("hostname");
    case "http_headers": return str("host");
    case "open_ports": return `${str("ip")}:${item.port ?? ""}/${str("protocol")}`;
    case "related_assets": return `${str("asset")} [${str("relationship_type")}]`;
    case "email_security": return str("domain");
    default: return key || JSON.stringify(item).slice(0, 80);
  }
}

function CountChip({ sign, n, tone }: { sign: string; n: number; tone: string }) {
  if (n === 0) return null;
  return <span className={`chip border ${tone}`}>{sign}{n}</span>;
}

function CategoryCard({ name, label, cat }: { name: string; label: string; cat: CompareCategory }) {
  const { added, removed, changed, counts } = cat;
  const noChange = counts.added + counts.removed + counts.changed === 0;
  const notComparable = cat.status === "not_comparable";
  const partial = cat.status === "partial";
  return (
    <div className="card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-200">{label}</h2>
        <div className="flex items-center gap-1.5">
          <CountChip sign="+" n={counts.added} tone="border-emerald-500/40 bg-emerald-500/10 text-emerald-300" />
          <CountChip sign="−" n={counts.removed} tone="border-red-500/40 bg-red-500/10 text-red-300" />
          <CountChip sign="~" n={counts.changed} tone="border-amber-500/40 bg-amber-500/10 text-amber-300" />
          {notComparable ? (
            <span className="chip border-slate-500/50 bg-slate-500/10 text-[11px] text-slate-300">not compared</span>
          ) : partial ? (
            <span className="chip border-slate-500/50 bg-slate-500/10 text-[11px] text-slate-300">partial · shared modules</span>
          ) : noChange ? (
            <span className="chip border-line bg-navy-900/60 text-[11px] text-slate-500">no changes</span>
          ) : null}
        </div>
      </div>
      {notComparable ? (
        <div className="px-5 py-4 text-[12px] text-slate-400">
          <div className="font-medium text-slate-300">Not compared — missing collection on one side.</div>
          <p className="mt-1 text-[11px] text-slate-500">
            {cat.coverage?.reason ?? "This category was not collected by both scans; missing data is not treated as a removal."}
          </p>
        </div>
      ) : (!noChange || partial) && (
        <div className="space-y-4 px-5 py-4">
          {partial && cat.coverage?.reason && (
            <p className="rounded border border-line bg-navy-950/50 px-3 py-2 text-[11px] text-slate-400">
              {cat.coverage.reason}
            </p>
          )}
          {added.length > 0 && (
            <div>
              <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-emerald-400">
                + Added in newer scan ({added.length})
              </div>
              <ul className="space-y-1">
                {added.map((item, i) => (
                  <li key={i} className="rounded border border-emerald-500/20 bg-emerald-500/5 px-3 py-2 text-[12px]">
                    <div className="break-all font-mono text-emerald-200">{itemHeadline(name, item)}</div>
                    <div className="mt-0.5 break-words text-[11px] text-slate-400">{shortValue(item)}</div>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {removed.length > 0 && (
            <div>
              <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-red-400">
                − Removed since older scan ({removed.length})
              </div>
              <ul className="space-y-1">
                {removed.map((item, i) => (
                  <li key={i} className="rounded border border-red-500/20 bg-red-500/5 px-3 py-2 text-[12px]">
                    <div className="break-all font-mono text-red-200">{itemHeadline(name, item)}</div>
                    <div className="mt-0.5 break-words text-[11px] text-slate-400">{shortValue(item)}</div>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {changed.length > 0 && (
            <div>
              <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-amber-400">
                ~ Changed ({changed.length})
              </div>
              <ul className="space-y-1.5">
                {changed.map((item, i) => (
                  <li key={i} className="rounded border border-amber-500/20 bg-amber-500/5 px-3 py-2 text-[12px]">
                    <div className="break-all font-mono text-amber-200">{item.key}</div>
                    <div className="mt-1 space-y-0.5">
                      {Object.entries(item.changes).map(([field, ch]) => (
                        <div key={field} className="break-words text-[11px] text-slate-400">
                          <span className="text-slate-300">{field}:</span>{" "}
                          <span className="text-red-300/90 line-through decoration-red-400/40">{shortValue(ch.before)}</span>
                          <ArrowRight className="mx-1 inline h-3 w-3 text-slate-500" />
                          <span className="text-emerald-300">{shortValue(ch.after)}</span>
                        </div>
                      ))}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function ComparePage() {
  const [params, setParams] = useSearchParams();
  const [scans, setScans] = useState<Scan[]>([]);
  const [baseId, setBaseId] = useState<string>(params.get("base") ?? "");
  const [otherId, setOtherId] = useState<string>(params.get("other") ?? "");
  const [cmp, setCmp] = useState<CompareResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [comparing, setComparing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .scans(100)
      .then((res) => {
        const done = res.items.filter((s) => s.status === "completed");
        setScans(done);
        if (!baseId && !otherId && done.length >= 2) {
          const latest = done[0];
          const prior = done.find((s) => s.id !== latest.id && s.target === latest.target) ?? done[1];
          setBaseId(String(prior.id));
          setOtherId(String(latest.id));
        }
      })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const runCompare = async (a = baseId, b = otherId) => {
    if (!a || !b) return;
    setComparing(true);
    setError(null);
    try {
      const res = await api.compareScans(Number(a), Number(b));
      setCmp(res);
      setParams({ base: a, other: b }, { replace: true });
    } catch (e) {
      setCmp(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setComparing(false);
    }
  };

  useEffect(() => {
    if (params.get("base") && params.get("other")) void runCompare(params.get("base")!, params.get("other")!);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const scanLabel = useMemo(() => {
    const m = new Map<number, Scan>();
    scans.forEach((s) => m.set(s.id, s));
    return (id: number) => {
      const s = m.get(id);
      return s ? `#${s.id} · ${s.target} · ${s.profile} · ${fmtTime(s.created_at)}` : `#${id}`;
    };
  }, [scans]);

  return (
    <>
      <PageHeader
        title="Scan Comparison"
        subtitle="Compare two completed scans of the same target: newly discovered and removed assets, plus changed values — added / removed / changed."
      />
      {error && <div className="mb-4"><ErrorBox message={error} /></div>}

      <div className="card mb-4 p-5">
        <div className="flex flex-wrap items-end gap-4">
          <div className="min-w-[240px] flex-1">
            <label className="mb-1 block text-[11px] uppercase tracking-wide text-slate-500">Base scan (older)</label>
            <select className="input" value={baseId} onChange={(e) => setBaseId(e.target.value)}>
              <option value="">Select a scan…</option>
              {scans.map((s) => <option key={s.id} value={s.id}>{scanLabel(s.id)}</option>)}
            </select>
          </div>
          <div className="flex h-9 items-center text-slate-500"><ArrowRight className="h-4 w-4" /></div>
          <div className="min-w-[240px] flex-1">
            <label className="mb-1 block text-[11px] uppercase tracking-wide text-slate-500">Newer scan</label>
            <select className="input" value={otherId} onChange={(e) => setOtherId(e.target.value)}>
              <option value="">Select a scan…</option>
              {scans.map((s) => <option key={s.id} value={s.id}>{scanLabel(s.id)}</option>)}
            </select>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={!baseId || !otherId || comparing}
            onClick={() => void runCompare()}
          >
            {comparing ? <Spinner /> : <GitCompare className="h-4 w-4" />}
            {comparing ? "Comparing…" : "Compare"}
          </button>
        </div>
        <p className="mt-2 text-[11px] text-slate-500">
          Both scans must be completed and share the same target. Categories whose module did not complete in
          both scans are marked <span className="text-slate-400">not compared</span> — missing data is never
          treated as a removal; changed DNS values/TTLs are not security vulnerabilities.
        </p>
      </div>

      {loading ? (
        <Spinner label="Loading scans…" />
      ) : scans.length < 2 && !cmp ? (
        <EmptyState icon={GitCompare} title="Need two completed scans of the same target">
          Run a reconnaissance scan, then run it again later (for example before and after a change). Both scans must be
          completed and target the same domain or IP.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">New Reconnaissance</Link>
          </div>
        </EmptyState>
      ) : cmp ? (
        <>
          <div className="grid gap-4 md:grid-cols-3">
            <div className="card p-4">
              <div className="text-[11px] uppercase tracking-wide text-slate-500">Base scan</div>
              <div className="mt-1 text-sm font-semibold text-slate-100">#{cmp.base.id} · {cmp.base.profile} · {cmp.base.mode}</div>
              <div className="mt-1 text-[11px] text-slate-500">{cmp.base.created_at ?? "—"} · {cmp.base.duration_ms ?? "—"} ms</div>
            </div>
            <div className="card p-4">
              <div className="text-[11px] uppercase tracking-wide text-slate-500">Newer scan</div>
              <div className="mt-1 text-sm font-semibold text-slate-100">#{cmp.other.id} · {cmp.other.profile} · {cmp.other.mode}</div>
              <div className="mt-1 text-[11px] text-slate-500">{cmp.other.created_at ?? "—"} · {cmp.other.duration_ms ?? "—"} ms</div>
            </div>
            <div className="card p-4">
              <div className="text-[11px] uppercase tracking-wide text-slate-500">Totals for {cmp.target}</div>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <span className="chip border-emerald-500/40 bg-emerald-500/10 text-emerald-300">+{cmp.summary.totals.added} added</span>
                <span className="chip border-red-500/40 bg-red-500/10 text-red-300">−{cmp.summary.totals.removed} removed</span>
                <span className="chip border-amber-500/40 bg-amber-500/10 text-amber-300">~{cmp.summary.totals.changed} changed</span>
              </div>
            </div>
          </div>

          {cmp.expired_certificates.length > 0 && (
            <div className="card mt-4 border border-red-500/30 p-4">
              <div className="text-[12px] font-semibold text-red-300">Expired certificates in newer scan</div>
              <ul className="mt-2 space-y-1 text-[12px] text-slate-300">
                {cmp.expired_certificates.map((c) => (
                  <li key={c.hostname} className="font-mono">
                    {c.hostname} — expired at {c.valid_until}
                    {c.newly_expired && <span className="ml-2 chip border-red-500/40 bg-red-500/10 text-[10px] text-red-300">newly expired</span>}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {(cmp.summary.not_comparable?.length ?? 0) > 0 && (
            <div className="card mt-4 flex flex-wrap items-center gap-x-2 gap-y-1 border border-line px-4 py-3 text-[12px] text-slate-400">
              <span className="font-semibold text-slate-300">Not compared</span>
              <span>
                {cmp.summary.not_comparable
                  ?.map((n) => CATEGORY_LABELS.find(([key]) => key === n)?.[1] ?? n)
                  .join(", ")}
              </span>
              <span className="text-[11px] text-slate-500">— module not collected by both scans; missing data is not a removal.</span>
            </div>
          )}
          {(cmp.summary.partial?.length ?? 0) > 0 && (
            <div className="mt-3 text-[11px] text-slate-500">
              Partial comparison (shared completed modules only):{" "}
              {cmp.summary.partial?.map((n) => CATEGORY_LABELS.find(([key]) => key === n)?.[1] ?? n).join(", ")}
            </div>
          )}

          <div className="mt-4 grid items-start gap-4 xl:grid-cols-2">
            {CATEGORY_LABELS.map(([name, label]) => (
              <CategoryCard key={name} name={name} label={label} cat={cmp.categories[name]} />
            ))}
          </div>
          <p className="mt-3 text-[11px] text-slate-500">{cmp.notes.join(" ")}</p>
        </>
      ) : (
        <div className="card flex items-center gap-3 p-5 text-[12px] text-slate-400">
          <RefreshCw className="h-4 w-4 text-slate-500" />
          Pick a base scan and a newer scan, then press Compare.
        </div>
      )}
    </>
  );
}
