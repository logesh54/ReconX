import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Download, Mail, PlusCircle, RefreshCw, Search } from "lucide-react";
import { api } from "../api";
import type { EmailSnapshot } from "../types";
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

const SPF_LABELS: Record<string, string> = {
  hardfail: "-all hardfail",
  softfail: "~all softfail",
  neutral: "?all neutral",
  pass_all: "+all pass all",
  none: "no all",
};

function spfTone(spf: EmailSnapshot["spf"]): "ok" | "warn" | "bad" | "muted" {
  if (!spf) return "bad";
  if (spf.all === "hardfail" && spf.issues.length === 0) return "ok";
  if (["softfail", "neutral", "none"].includes(spf.all) || spf.lookup_limit_exceeded) return "warn";
  return "bad";
}

function dmarcTone(ev: EmailSnapshot): "ok" | "warn" | "bad" | "muted" {
  const d = ev.dmarc;
  if (!d) return "bad";
  if (d.issues.length > 0 && (d.policy === null || d.issues.some((i) => i.code !== "missing_policy"))) return "bad";
  if (d.policy === "reject" && (d.pct === null || d.pct >= 100)) return "ok";
  if (d.policy === "reject" || d.policy === "quarantine") return "warn";
  return "warn";
}

function toneClass(tone: string, extra = ""): string {
  const base = {
    ok: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
    warn: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    bad: "border-red-500/40 bg-red-500/10 text-red-300",
    muted: "border-slate-500/40 bg-slate-500/10 text-slate-400",
  }[tone] ?? "border-slate-500/40 bg-slate-500/10 text-slate-400";
  return `chip border ${base} ${extra}`;
}

function severityClass(sev: string): string {
  switch (sev) {
    case "medium": return "text-amber-300";
    case "high": return "text-red-300";
    case "critical": return "text-red-300";
    case "low": return "text-sky-300";
    default: return "text-slate-400";
  }
}

function hasExposure(ev: EmailSnapshot): boolean {
  return (ev.observations?.findings ?? []).some((f) => f.title.startsWith("Potential email spoofing exposure"));
}

export default function EmailIntelPage() {
  const { items, options, selected, setSelected, loading, error, refresh } =
    useIntelScanResults<EmailSnapshot>(
      () => api.intelEmail(),
      (scanId) => api.intelEmail(scanId),
      () => api.intelScanOptions("email"),
    );
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<"all" | "exposed" | "dmarc_missing" | "spf_missing" | "clean">("all");

  const stats = useMemo(() => {
    const exposures = items.filter((e) => hasExposure(e)).length;
    const dmarcEnforced = items.filter((e) => e.dmarc && (e.dmarc.policy === "reject" || e.dmarc.policy === "quarantine")).length;
    const dmarcMissing = items.filter((e) => !e.dmarc || e.dmarc.policy === "none").length;
    const spfStrict = items.filter((e) => e.spf && e.spf.all === "hardfail" && e.spf.issues.length === 0).length;
    const dkimFound = items.filter((e) => (e.dkim ?? []).some((d) => d.key_present)).length;
    return { domains: new Set(items.map((e) => e.domain)).size, exposures, dmarcEnforced, dmarcMissing, spfStrict, dkimFound };
  }, [items]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((e) => {
      if (filter === "exposed" && !hasExposure(e)) return false;
      if (filter === "dmarc_missing" && e.dmarc && e.dmarc.policy === "reject") return false;
      if (filter === "spf_missing" && e.spf) return false;
      if (filter === "clean" && (hasExposure(e) || (e.observations?.findings ?? []).some((f) => f.severity === "low" || f.severity === "medium"))) return false;
      if (!q) return true;
      return (
        e.domain.toLowerCase().includes(q) ||
        (e.target ?? "").toLowerCase().includes(q) ||
        (e.spf?.all ?? "").toLowerCase().includes(q) ||
        (e.dmarc?.policy ?? "").toLowerCase().includes(q)
      );
    });
  }, [items, query, filter]);

  const exportCsv = () => {
    const header = ["domain", "mx", "spf_policy", "spf_lookups", "spf_records", "dmarc_policy", "dmarc_pct",
      "dmarc_rua", "dkim_selectors", "dnssec", "findings", "target", "scan_id", "collected_at"];
    const lines = [header.join(",")];
    for (const e of filtered) {
      lines.push([
        e.domain, (e.mx ?? []).map((m) => `${m.preference} ${m.exchange}`).join(";"),
        e.spf?.all ?? "", e.spf?.lookups ?? "", e.spf?.records ?? "",
        e.dmarc?.policy ?? "", e.dmarc?.pct ?? "", e.dmarc?.rua ?? "",
        (e.dkim ?? []).map((d) => d.selector).join(";"),
        e.dnssec === null ? "" : String(e.dnssec),
        (e.observations?.findings ?? []).map((f) => `${f.severity}:${f.title}`).join(" | "),
        e.target ?? "", e.scan_id, e.collected_at ?? "",
      ].map(csvEscape).join(","));
    }
    downloadBlob("reconx-email-security.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
  };

  const exportJson = () => downloadBlob("reconx-email-security.json", JSON.stringify({ items: filtered }, null, 2), "application/json");

  return (
    <>
      <PageHeader
        title="Email Security"
        subtitle="SPF, DMARC, DKIM selectors, MX and DNSSEC delegation from passive DNS — record facts vs exposure observations are labelled."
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
          id="email-target"
          options={options}
          selected={selected}
          onChange={setSelected}
          countLabel={(n) => `${n} email ${n === 1 ? "analysis" : "analyses"}`}
        />
      )}

      {loading ? (
        <Spinner label="Loading email security analyses…" />
      ) : items.length === 0 ? (
        <EmptyState icon={Mail} title="No email security analyses yet">
          Run a passive <span className="font-medium text-slate-200">Domain Intelligence</span>,{" "}
          <span className="font-medium text-slate-200">Full Passive Recon</span> or a custom scan including Email Security
          against a domain. Queries: MX, SPF TXT, _dmarc TXT, 10 common DKIM selectors and DS.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
            <StatCard label="Domains" value={stats.domains} icon={Mail} hint="analyses (selected scan)" />
            <StatCard label="DMARC enforced" value={stats.dmarcEnforced} icon={Mail} hint="reject / quarantine" />
            <StatCard label="DMARC missing/none" value={stats.dmarcMissing} icon={Mail} hint="no record or monitor-only" />
            <StatCard label="SPF strict (-all)" value={stats.spfStrict} icon={Mail} hint="hardfail, no record issues" />
            <StatCard label="DKIM active keys" value={stats.dkimFound} icon={Mail} hint="public key at probed selectors" />
            <StatCard label="Spoofing exposure" value={stats.exposures} icon={Mail} hint="heuristic observation only" />
          </div>

          <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
            <div className="relative min-w-[220px] max-w-md flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                className="input pl-8"
                placeholder="Filter by domain, SPF/DMARC policy or target…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(["all", "exposed", "dmarc_missing", "spf_missing", "clean"] as const).map((f) => (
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
                  <th>Domain</th>
                  <th>MX</th>
                  <th>SPF</th>
                  <th>DMARC</th>
                  <th>DKIM</th>
                  <th>DNSSEC</th>
                  <th>Observations</th>
                  <th>Scan</th>
                  <th>Collected</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((e) => {
                  const spf = e.spf;
                  const dmarc = e.dmarc;
                  const findings = e.observations?.findings ?? [];
                  const exposure = findings.find((f) => f.title.startsWith("Potential email spoofing exposure"));
                  return (
                    <tr key={e.id}>
                      <td className="align-top">
                        <div className="break-all font-mono text-[12px] text-slate-100">{e.domain}</div>
                        {e.target && e.target !== e.domain && (
                          <div className="text-[11px] text-slate-500">{e.target}</div>
                        )}
                        {exposure && (
                          <span className="chip mt-1 border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-300">
                            spoofing exposure (observation)
                          </span>
                        )}
                      </td>
                      <td className="align-top">
                        {(e.mx ?? []).length > 0 ? (
                          <>
                            <div className="text-[11px] text-slate-300">{e.mx.length} record{e.mx.length === 1 ? "" : "s"}</div>
                            <div className="max-w-[160px] break-all text-[10px] text-slate-500">
                              {e.mx.slice(0, 2).map((m) => `${m.preference} ${m.exchange}`).join(" · ")}
                              {e.mx.length > 2 ? ` +${e.mx.length - 2}` : ""}
                            </div>
                          </>
                        ) : <span className="text-[11px] text-slate-500">none</span>}
                      </td>
                      <td className="align-top">
                        {spf ? (
                          <>
                            <span className={toneClass(spfTone(spf))}>{SPF_LABELS[spf.all] ?? spf.all}</span>
                            <div className="mt-1 text-[10px] text-slate-500">
                              {spf.lookups} DNS lookup{spf.lookups === 1 ? "" : "s"}
                              {spf.records > 1 ? ` · ${spf.records} records` : ""}
                              {spf.lookup_limit_exceeded ? " · limit exceeded" : ""}
                            </div>
                          </>
                        ) : <span className={toneClass("bad")}>missing</span>}
                      </td>
                      <td className="align-top">
                        {dmarc ? (
                          <>
                            <span className={toneClass(dmarcTone(e))}>
                              {dmarc.policy ? `p=${dmarc.policy}` : "no p="}
                              {dmarc.pct !== null && dmarc.pct < 100 ? ` · pct ${dmarc.pct}%` : ""}
                            </span>
                            <div className="mt-1 max-w-[190px] break-all text-[10px] text-slate-500">
                              {dmarc.rua ? `rua ${dmarc.rua}` : "no rua"}
                              {dmarc.subdomain_policy ? ` · sp=${dmarc.subdomain_policy}` : ""}
                              {dmarc.issues.length > 0 ? ` · ${dmarc.issues.length} record issue(s)` : ""}
                            </div>
                          </>
                        ) : <span className={toneClass("bad")}>missing</span>}
                      </td>
                      <td className="align-top">
                        {(e.dkim ?? []).length > 0 ? (
                          <>
                            <span className="chip border-sky-500/40 bg-sky-500/10 text-sky-300">
                              {e.dkim.length} selector{e.dkim.length === 1 ? "" : "s"}
                            </span>
                            <div className="mt-1 flex max-w-[200px] flex-wrap gap-1 text-[10px] text-slate-500">
                              {e.dkim.slice(0, 3).map((d) => (
                                <span key={d.selector} className="whitespace-nowrap rounded border border-line bg-navy-900/60 px-1 py-0.5">
                                  {d.selector}{d.key_present ? "" : " (no key)"}
                                </span>
                              ))}
                              {e.dkim.length > 3 && <span className="whitespace-nowrap">+{e.dkim.length - 3} more</span>}
                            </div>
                          </>
                        ) : (
                          <span className="chip border-slate-500/40 bg-slate-500/10 text-slate-400">none at common selectors</span>
                        )}
                      </td>
                      <td className="align-top">
                        <span className={toneClass(e.dnssec ? "ok" : "muted")}>{e.dnssec ? "enabled" : "not enabled"}</span>
                      </td>
                      <td className="align-top">
                        {findings.length === 0 ? (
                          <span className="text-[11px] text-emerald-300">no findings</span>
                        ) : (
                          <ul className="max-w-[300px] space-y-0.5 text-[11px]">
                            {findings.slice(0, 4).map((f, idx) => (
                              <li key={idx} className={severityClass(f.severity)}>
                                <span className="uppercase opacity-70">[{f.severity}]</span> {f.title}
                              </li>
                            ))}
                            {findings.length > 4 && (
                              <li className="text-slate-500">+{findings.length - 4} more on scan detail</li>
                            )}
                          </ul>
                        )}
                      </td>
                      <td className="align-top">
                        <Link to={`/scans/${e.scan_id}`} className="text-[12px] text-blue-300 hover:text-blue-200">
                          scan #{e.scan_id}
                        </Link>
                      </td>
                      <td className="whitespace-nowrap align-top text-[11px] text-slate-500">{fmtTime(e.collected_at)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            SPF/DMARC/DKIM/MX/DNSSEC results are DNS-published configuration facts; “Potential email spoofing exposure” is a
            heuristic observation combining weak/missing SPF and DMARC and does not prove exploitability — enforcement depends
            on receiving mail systems. DKIM selectors are chosen by the domain, so “none at common selectors” is not proof DKIM is unused.
          </p>
        </>
      )}
    </>
  );
}
