import { useEffect, useState } from "react";
import { CheckCircle2, Info, Radar, XCircle } from "lucide-react";
import { api } from "../api";
import type { Health, Meta } from "../types";
import { ErrorBox, PageHeader, Spinner } from "../components/ui";

export default function About() {
  const [meta, setMeta] = useState<Meta | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api.meta(), api.health()])
      .then(([m, h]) => {
        setMeta(m);
        setHealth(h);
      })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
  }, []);

  if (error) return (<><PageHeader title="About ReconX" /><ErrorBox message={error} /></>);
  if (!meta || !health) return <Spinner />;

  return (
    <>
      <PageHeader title="About ReconX" subtitle="Local-first domain & IP intelligence reconnaissance platform." />

      <div className="card mb-4 flex flex-wrap items-center gap-4 p-5">
        <span className="flex h-12 w-12 items-center justify-center rounded-xl border border-blue-500/30 bg-blue-500/15 text-blue-300">
          <Radar className="h-6 w-6" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="text-lg font-semibold text-slate-100">
            Recon<span className="text-blue-400">X</span> <span className="text-sm font-normal text-slate-400">v{meta.version}</span>
          </div>
          <div className="text-[12px] text-slate-400">
            Build phase {meta.phase} · dashboard {window.location.origin} · pid {health.pid} · uptime {Math.round(health.uptime_s)}s
          </div>
        </div>
        <div className="text-right text-[12px] text-slate-400">
          <div>Database revision <span className="font-mono text-slate-200">{health.db.revision ?? "—"}</span> (head {health.db.head ?? "—"})</div>
          <div className="mt-1 text-slate-500">Bound to loopback only · API documented at <span className="font-mono">/api/docs</span></div>
        </div>
      </div>

      <div className="card mb-4">
        <div className="flex items-center justify-between px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-200">External tool availability</h2>
          <span className="text-[11px] text-slate-500">
            {meta.tools.filter((t) => t.available).length}/{meta.tools.length} available · probed by capability, not by name
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="table-base">
            <thead>
              <tr>
                <th>Tool</th>
                <th>Status</th>
                <th>Version</th>
                <th>Phase</th>
                <th>Purpose</th>
                <th>Path / hint</th>
              </tr>
            </thead>
            <tbody>
              {meta.tools.map((t) => (
                <tr key={t.name}>
                  <td className="font-mono text-[12px] text-slate-200">{t.name}</td>
                  <td>
                    {t.available ? (
                      <span className="chip border-emerald-500/40 bg-emerald-500/10 text-emerald-300">
                        <CheckCircle2 className="h-3.5 w-3.5" /> available
                      </span>
                    ) : (
                      <span className="chip border-slate-500/40 bg-slate-500/10 text-slate-400">
                        <XCircle className="h-3.5 w-3.5" /> missing
                      </span>
                    )}
                  </td>
                  <td className="font-mono text-[12px] text-slate-300">{t.version ?? "—"}</td>
                  <td className="text-slate-400">P{t.phase}</td>
                  <td className="text-[12px] text-slate-400">{t.purpose}</td>
                  <td className="max-w-xs truncate font-mono text-[11px] text-slate-500" title={t.available ? t.path ?? "" : t.install_hint}>
                    {t.available ? t.path : t.install_hint}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <div className="card p-5">
          <h2 className="text-sm font-semibold text-slate-200">Registered modules</h2>
          <div className="mt-3 space-y-2">
            {meta.modules.map((m) => (
              <div key={m.name} className="rounded-lg border border-line bg-navy-900/40 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[13px] font-medium text-slate-100">{m.title}</span>
                  <span className="font-mono text-[11px] text-slate-500">{m.name}</span>
                  <span className="chip ml-auto border-line bg-navy-900/60 text-slate-400">{m.activity}</span>
                  <span className="chip border-line bg-navy-900/60 text-slate-400">phase {m.phase}</span>
                </div>
                <p className="mt-1 text-[12px] text-slate-400">{m.description}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="card p-5">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <Info className="h-4 w-4 text-slate-400" /> Current build scope &amp; known limitations
          </h2>
          <ul className="mt-3 list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-slate-400">
            <li>Phase 2 ships passive domain intelligence (RDAP) and DNS intelligence (records, DMARC/DKIM/SPF signals, provider inference, raw responses as evidence).</li>
            <li>Phase 3 adds passive subdomain discovery (crt.sh + subfinder/amass/assetfinder, dedupe, DNS resolution, wildcard detection) and IP intelligence (RDAP network registration, Team Cymru ASN/prefix, reverse DNS, optional IPinfo enrichment, heuristic cloud/hosting indicators).</li>
            <li>Phase 4 adds authorized HTTP/HTTPS analysis (status, HTTPS availability, redirects, security-header/cookie observations), technology fingerprinting (WhatWeb + httpx + built-in header/body rules), WAF detection (wafw00f + provider header heuristics) and CDN detection (CNAME patterns, response headers, ASN/ownership naming — no origin-IP claims).</li>
            <li>Phase 5 adds authorized TLS/SSL analysis (certificate subject/issuer/SAN/validity/chain, protocol support, HSTS, testssl.sh observation findings) and passive email security analysis (SPF, DMARC, DKIM selectors, MX, DNSSEC, spoofing-exposure observation).</li>
            <li>Phase 6 adds authorized port &amp; service discovery (naabu top-100 connect scan + nmap -sV; allowlist-aware IP resolution, metadata never allowed), passive related assets (nameserver/mail/CNAME domains, external certificate SANs, ASNs from stored evidence) and evidence-only graph enrichment (CDN, WAF, technologies, certificates, ports, related assets).</li>
            <li>Phase 7 adds full report generation per scan (HTML, PDF via WeasyPrint, JSON, per-category CSV + multi-sheet XLSX, evidence folder with JSONL + index, SHA-256 manifest, API + UI download) and historical scan comparison (subdomains, DNS, IPs/ASNs, technologies, CDN, WAF, certificates incl. newly expired, HTTP security headers, open ports, related assets, email security and findings: added / removed / changed).</li>
            <li>Phase 8 adds a dedicated Security Headers assessment module (nine browser security headers over HTTPS and HTTP with context-sensitive correct / weak / missing / not assessed / error states, evidence, findings, reports, comparison and a dedicated dashboard tab).</li>
            <li>Dashboard is local-only and unauthenticated by design — it binds to 127.0.0.1 and validates the Host header.</li>
            <li>Optional external tools never crash the app; missing tools are reported here and modules that need them fail gracefully.</li>
          </ul>
        </div>
      </div>
    </>
  );
}
