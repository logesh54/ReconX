import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Download, PlusCircle, RefreshCw, Search } from "lucide-react";
import { api } from "../api";
import type { TlsSnapshot } from "../types";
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

type CertState = {
  expired: boolean;
  soon: boolean;
  selfSigned: boolean;
  mismatch: boolean;
  legacy: string[];
  daysLeft: number | null;
};

function cnOf(subject: string | null): string | null {
  if (!subject) return null;
  const m = subject.match(/commonName=([^,]+)/);
  return m ? m[1].trim() : subject;
}

function certMatches(host: string, san: string[], subject: string | null): boolean {
  const h = host.trim().toLowerCase().replace(/\.$/, "");
  if (!h) return true;
  let names = san.map((v) => v.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean);
  if (names.length === 0) {
    const cn = cnOf(subject);
    if (cn) names = [cn.trim().toLowerCase()];
  }
  const isIp = /^[0-9a-f:.]+$/i.test(h) && (h.includes(":") || /^\d+\.\d+\.\d+\.\d+$/.test(h));
  for (const name of names) {
    if (isIp) {
      if (name === h) return true;
      continue;
    }
    if (name === h) return true;
    if (name.startsWith("*.") && !h.startsWith("*.")) {
      const suffix = name.slice(1);
      if (h.endsWith(suffix) && h.split(".").length === name.split(".").length) return true;
    }
  }
  return false;
}

function certState(t: TlsSnapshot): CertState {
  const st = t.evidence?.status ?? {};
  const until = t.valid_until ? new Date(t.valid_until) : null;
  const now = Date.now();
  const expired = st.expired ?? (until ? until.getTime() <= now : false);
  const daysLeft = st.days_left ?? (until ? Math.floor((until.getTime() - now) / 86400000) : null);
  const soon = !expired && (st.expiring_soon ?? (daysLeft !== null && daysLeft <= 30));
  const legacy = t.protocols.filter((p) => p.supported && (p.version === "TLSv1" || p.version === "TLSv1.1")).map((p) => p.version);
  return {
    expired, soon, daysLeft,
    selfSigned: st.self_signed ?? (!!t.subject && t.subject === t.issuer),
    mismatch: !certMatches(t.hostname, t.san ?? [], t.subject),
    legacy,
  };
}

function evidenceLines(t: TlsSnapshot): string[] {
  const out: string[] = [];
  const ev = t.evidence ?? {};
  if (ev.serial) out.push(`serial: ${ev.serial}`);
  if (ev.handshake_protocol) out.push(`handshake: ${ev.handshake_protocol}${ev.handshake_cipher ? ` · ${ev.handshake_cipher}` : ""}`);
  if (t.chain?.length) out.push(`chain: ${t.chain.length} certificate(s)`);
  if (t.hsts === true) out.push(`HSTS: ${ev.hsts_header ?? "present"}`);
  else if (t.hsts === false) out.push("HSTS header absent");
  if (t.ciphers?.length) out.push(`ciphers: ${t.ciphers.slice(0, 3).join(", ")}${t.ciphers.length > 3 ? ` +${t.ciphers.length - 3}` : ""}`);
  if (out.length === 0) out.push("certificate details stored in evidence");
  return out;
}

function validityChip(cs: CertState): { label: string; cls: string } {
  if (cs.expired) return { label: "expired", cls: "border-red-500/40 bg-red-500/10 text-red-300" };
  if (cs.soon) return { label: `expires in ${cs.daysLeft}d`, cls: "border-amber-500/40 bg-amber-500/10 text-amber-300" };
  return { label: cs.daysLeft !== null ? `valid (${cs.daysLeft}d left)` : "valid", cls: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" };
}

export default function TlsIntelPage() {
  const { items, options, selected, setSelected, loading, error, refresh } =
    useIntelScanResults<TlsSnapshot>(
      () => api.intelTls(),
      (scanId) => api.intelTls(scanId),
      () => api.intelScanOptions("tls"),
    );
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<"all" | "expired" | "expiring" | "mismatch" | "legacy" | "hsts_missing">("all");

  const enriched = useMemo(() => items.map((t) => ({ t, cs: certState(t) })), [items]);

  const stats = useMemo(() => ({
    certs: items.length,
    expired: enriched.filter((x) => x.cs.expired).length,
    expiring: enriched.filter((x) => x.cs.soon).length,
    legacy: enriched.filter((x) => x.cs.legacy.length > 0).length,
    hstsMissing: items.filter((t) => t.hsts === false).length,
    mismatch: enriched.filter((x) => x.cs.mismatch).length,
  }), [items, enriched]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return enriched.filter(({ t, cs }) => {
      if (filter === "expired" && !cs.expired) return false;
      if (filter === "expiring" && !cs.soon) return false;
      if (filter === "mismatch" && !cs.mismatch) return false;
      if (filter === "legacy" && cs.legacy.length === 0) return false;
      if (filter === "hsts_missing" && t.hsts !== false) return false;
      if (!q) return true;
      return (
        t.hostname.toLowerCase().includes(q) ||
        (t.subject ?? "").toLowerCase().includes(q) ||
        (t.issuer ?? "").toLowerCase().includes(q) ||
        (t.target ?? "").toLowerCase().includes(q) ||
        (t.san ?? []).some((san) => san.toLowerCase().includes(q))
      );
    });
  }, [enriched, query, filter]);

  const exportCsv = () => {
    const header = ["hostname", "port", "subject", "issuer", "san", "valid_from", "valid_until", "expired",
      "mismatch", "self_signed", "protocols_supported", "legacy_protocols", "hsts", "signature_algorithm",
      "key_type", "key_bits", "target", "scan_id", "collected_at"];
    const lines = [header.join(",")];
    for (const { t, cs } of filtered) {
      lines.push([
        t.hostname, t.port, t.subject ?? "", t.issuer ?? "", (t.san ?? []).join(";"),
        t.valid_from ?? "", t.valid_until ?? "", cs.expired ? "true" : "false", cs.mismatch ? "true" : "false",
        cs.selfSigned ? "true" : "false", t.protocols.filter((p) => p.supported).map((p) => p.version).join(";"),
        cs.legacy.join(";"), t.hsts === null ? "" : String(t.hsts), t.signature_algorithm ?? "",
        t.public_key_type ?? "", t.key_bits ?? "", t.target ?? "", t.scan_id, t.collected_at ?? "",
      ].map(csvEscape).join(","));
    }
    downloadBlob("reconx-tls-certificates.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
  };

  const exportJson = () => downloadBlob("reconx-tls-certificates.json", JSON.stringify({ items: filtered.map((x) => x.t) }, null, 2), "application/json");

  return (
    <>
      <PageHeader
        title="TLS/SSL Analysis"
        subtitle="Certificate subject/issuer, SAN, validity, chain, protocol support, HSTS and testssl.sh observations — confirmed facts vs scanner observations are labelled."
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
          id="tls-target"
          options={options}
          selected={selected}
          onChange={setSelected}
          countLabel={(n) => `${n} certificate${n === 1 ? "" : "s"}`}
        />
      )}

      {loading ? (
        <Spinner label="Loading TLS certificates…" />
      ) : items.length === 0 ? (
        <EmptyState icon={AlertTriangle} title="No TLS assessments yet">
          Run an authorized <span className="font-medium text-slate-200">Infrastructure Discovery</span> scan against a
          domain (active mode, explicit authorization). Certificates are inspected directly on port 443 and testssl.sh
          runs against the apex when installed.
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">
              <PlusCircle className="h-4 w-4" /> New Reconnaissance
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
            <StatCard label="Certificates" value={stats.certs} icon={AlertTriangle} hint="certificates (selected scan)" />
            <StatCard label="Expired" value={stats.expired} icon={AlertTriangle} hint="valid_until in the past" />
            <StatCard label="Expiring ≤30d" value={stats.expiring} icon={AlertTriangle} hint="renew soon" />
            <StatCard label="Name mismatch" value={stats.mismatch} icon={AlertTriangle} hint="host not in SAN/CN" />
            <StatCard label="Legacy protocols" value={stats.legacy} icon={AlertTriangle} hint="TLS 1.0 / 1.1 handshake" />
            <StatCard label="HSTS missing" value={stats.hstsMissing} icon={AlertTriangle} hint="no Strict-Transport-Security" />
          </div>

          <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
            <div className="relative min-w-[220px] max-w-md flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                className="input pl-8"
                placeholder="Filter by hostname, subject, issuer, SAN or target…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(["all", "expired", "expiring", "mismatch", "legacy", "hsts_missing"] as const).map((f) => (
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
                  <th>Hostname</th>
                  <th>Subject / Issuer</th>
                  <th>Validity</th>
                  <th>Protocols</th>
                  <th>SAN</th>
                  <th>Key</th>
                  <th>HSTS</th>
                  <th>Evidence</th>
                  <th>Scan</th>
                  <th>Collected</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map(({ t, cs }) => {
                  const vc = validityChip(cs);
                  const supported = t.protocols.filter((p) => p.supported);
                  return (
                    <tr key={t.id}>
                      <td className="min-w-[170px] align-top">
                        <div className="break-words font-mono text-[12px] text-slate-100">{t.hostname}:{t.port}</div>
                        <div className="mt-1 flex flex-wrap gap-1">
                          {cs.mismatch && <span className="chip border-red-500/40 bg-red-500/10 text-[10px] text-red-300">name mismatch</span>}
                          {cs.selfSigned && <span className="chip border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-300">self-signed</span>}
                          {t.target && <span className="text-[11px] text-slate-500">{t.target}</span>}
                        </div>
                      </td>
                      <td className="align-top">
                        <div className="max-w-[240px] break-words text-[11px] text-slate-300">{cnOf(t.subject) ?? t.subject ?? "—"}</div>
                        <div className="max-w-[240px] break-words text-[11px] text-slate-500">{cnOf(t.issuer) ?? t.issuer ?? "—"}</div>
                      </td>
                      <td className="align-top">
                        <span className={`chip border ${vc.cls}`}>{vc.label}</span>
                        <div className="mt-1 whitespace-nowrap font-mono text-[10px] text-slate-500">{t.valid_until ?? "—"}</div>
                      </td>
                      <td className="align-top">
                        <div className="flex max-w-[180px] flex-wrap gap-1">
                          {supported.length > 0 ? supported.map((p) => (
                            <span
                              key={p.version}
                              className={`chip border text-[10px] ${
                                p.version === "TLSv1" || p.version === "TLSv1.1"
                                  ? "border-red-500/40 bg-red-500/10 text-red-300"
                                  : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                              }`}
                            >
                              {p.version}
                            </span>
                          )) : <span className="text-[11px] text-slate-500">—</span>}
                        </div>
                      </td>
                      <td className="align-top">
                        <span className="chip border-line bg-navy-900/60 text-[11px] text-slate-300">{t.san?.length ?? 0} name{t.san?.length === 1 ? "" : "s"}</span>
                        {(t.san ?? []).length > 0 && (
                          <div className="mt-1 max-w-[190px] break-all text-[10px] text-slate-500">
                            {(t.san ?? []).slice(0, 3).join(", ")}{(t.san ?? []).length > 3 ? ` +${t.san.length - 3}` : ""}
                          </div>
                        )}
                      </td>
                      <td className="align-top whitespace-nowrap text-[11px] text-slate-300">
                        {t.public_key_type ? `${t.public_key_type.replace("Encryption", "")}${t.key_bits ? ` ${t.key_bits}` : ""}` : "—"}
                        <div className="text-[10px] text-slate-500">{t.signature_algorithm ?? ""}</div>
                      </td>
                      <td className="align-top">
                        <span className={`chip border text-[11px] ${
                          t.hsts === true
                            ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                            : t.hsts === false
                              ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                              : "border-slate-500/40 bg-slate-500/10 text-slate-400"
                        }`}>
                          {t.hsts === true ? "set" : t.hsts === false ? "missing" : "n/a"}
                        </span>
                      </td>
                      <td className="align-top">
                        <ul className="max-w-[250px] space-y-0.5 text-[11px] text-slate-400">
                          {evidenceLines(t).map((line, idx) => (
                            <li key={idx} className="break-all">{line}</li>
                          ))}
                        </ul>
                      </td>
                      <td className="align-top">
                        <Link to={`/scans/${t.scan_id}`} className="text-[12px] text-blue-300 hover:text-blue-200">
                          scan #{t.scan_id}
                        </Link>
                      </td>
                      <td className="whitespace-nowrap align-top text-[11px] text-slate-500">{fmtTime(t.collected_at)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            Expired, name-mismatch, self-signed, legacy-protocol and HSTS observations are confirmed from the certificate and
            handshake or the HTTPS response. testssl.sh severities are shown as scanner observations on the scan detail page.
            Protocol support depends on both server and local TLS policy.
          </p>
        </>
      )}
    </>
  );
}
