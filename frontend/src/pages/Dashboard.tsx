import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  Activity,
  ArrowRight,
  Cloud,
  Cpu,
  Database,
  GitBranch,
  Globe,
  Lock,
  Mail,
  Link2,
  Network,
  PlusCircle,
  Server,
  Shield,
  ShieldAlert,
  Wifi,
} from "lucide-react";
import { api } from "../api";
import type { Dashboard as DashboardData } from "../types";
import {
  EmptyState,
  ErrorBox,
  PageHeader,
  Spinner,
  StatCard,
  StatusBadge,
  fmtTime,
} from "../components/ui";

export default function Dashboard() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let stop = false;
    const load = async () => {
      try {
        const d = await api.dashboard();
        if (!stop) {
          setData(d);
          setError(null);
        }
      } catch (e) {
        if (!stop) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (!stop) setLoading(false);
      }
    };
    load();
    const id = setInterval(load, 10000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, []);

  if (loading && !data) return <Spinner label="Loading dashboard…" />;
  if (!data) {
    return (
      <>
        <PageHeader title="Dashboard" />
        <ErrorBox message={error ?? "Dashboard is unavailable."} />
      </>
    );
  }

  const s = data.stats;
  const hasScans = s.total_scans > 0;

  return (
    <>
      <PageHeader title="Dashboard" subtitle="Live overview computed from stored scan data — no placeholder numbers.">
        <Link to="/scan/new" className="btn btn-primary">
          <PlusCircle className="h-4 w-4" /> New Reconnaissance
        </Link>
      </PageHeader>

      <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
        <StatCard label="Total Scans" value={s.total_scans} icon={Activity}
          hint={s.scans_running > 0 ? `${s.scans_running} running now` : "all time"} />
        <StatCard label="Domains Analyzed" value={s.domains_analyzed} icon={Globe} />
        <StatCard label="DNS Records" value={s.dns_records} icon={Database} />
        <StatCard label="IP Addresses" value={s.ip_addresses} icon={Server} />
        <StatCard label="Subdomains" value={s.subdomains} icon={GitBranch} />
        <StatCard label="Live Hosts" value={s.live_hosts} icon={Wifi} />
        <StatCard label="WAF Providers" value={s.waf_providers} icon={Shield} />
        <StatCard label="CDN Providers" value={s.cdn_providers} icon={Cloud} />
        <StatCard label="Technologies" value={s.technologies} icon={Cpu} />
        <StatCard label="TLS Hosts" value={s.tls_hosts} icon={Lock}
          hint={s.tls_hosts > 0 ? "certificates analysed" : "active TLS scan required"} />
        <StatCard label="Email Domains" value={s.email_domains} icon={Mail}
          hint={s.email_domains > 0 ? `${s.email_dmarc_missing} without DMARC` : "passive scan required"} />
        <StatCard label="Open Ports" value={s.open_ports} icon={Network}
          hint={s.open_ports > 0 ? "observed by authorized scans" : "active port scan required"} />
        <StatCard label="Related Assets" value={s.related_assets} icon={Link2}
          hint={s.related_assets > 0 ? "external assets linked by evidence" : "no related assets yet"} />
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <div className="card p-5 xl:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Scan Activity — last 14 days</h2>
            <span className="text-[11px] text-slate-500">scans created per day</span>
          </div>
          <div className="h-[220px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.activity} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1c2a45" vertical={false} />
                <XAxis
                  dataKey="date"
                  tickFormatter={(d: string) => d.slice(5)}
                  stroke="#5b6f92"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis allowDecimals={false} stroke="#5b6f92" fontSize={11} tickLine={false} axisLine={false} />
                <Tooltip
                  contentStyle={{ background: "#0d1628", border: "1px solid #1c2a45", borderRadius: 8, fontSize: 12 }}
                  labelStyle={{ color: "#93c5fd" }}
                />
                <Bar dataKey="scans" name="Scans" fill="#3b82f6" radius={[4, 4, 0, 0]} maxBarSize={24} />
                <Bar dataKey="completed" name="Completed" fill="#22d3ee" radius={[4, 4, 0, 0]} maxBarSize={24} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Findings</h2>
            <ShieldAlert className="h-4 w-4 text-slate-500" />
          </div>
          <div className="text-3xl font-semibold tabular-nums text-slate-100">{s.findings}</div>
          <p className="mt-2 text-[12px] leading-relaxed text-slate-400">
            Observations and confirmed findings recorded across scans. Confirmed items are always
            distinguished from heuristic observations.
          </p>
          <Link to="/scans" className="btn mt-4">
            Review scans <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <div className="card xl:col-span-2">
          <div className="flex items-center justify-between px-5 py-4">
            <h2 className="text-sm font-semibold text-slate-200">Recent Scans</h2>
            <Link to="/scans" className="text-[12px] text-blue-300 hover:text-blue-200">
              View all
            </Link>
          </div>
          {data.recent_scans.length === 0 ? (
            <div className="px-5 pb-6">
              <EmptyState icon={Activity} title="No scans yet">
                Start with a passive reconnaissance scan of a domain or IP you are authorized to assess.
                <div className="mt-4">
                  <Link to="/scan/new" className="btn btn-primary">
                    <PlusCircle className="h-4 w-4" /> New Reconnaissance
                  </Link>
                </div>
              </EmptyState>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="table-base">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Target</th>
                    <th>Profile</th>
                    <th>Mode</th>
                    <th>Status</th>
                    <th>Progress</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recent_scans.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <Link to={`/scans/${r.id}`} className="text-blue-300 hover:text-blue-200">
                          #{r.id}
                        </Link>
                      </td>
                      <td className="font-medium text-slate-200">{r.target}</td>
                      <td className="text-slate-400">{r.profile}</td>
                      <td className="text-slate-400">{r.mode}</td>
                      <td><StatusBadge status={r.status} /></td>
                      <td>
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 w-20 overflow-hidden rounded-full bg-navy-700">
                            <div
                              className={`h-full rounded-full ${r.status === "failed" ? "bg-red-500" : "bg-blue-500"}`}
                              style={{ width: `${r.progress_percent}%` }}
                            />
                          </div>
                          <span className="text-[11px] tabular-nums text-slate-400">{r.progress_percent}%</span>
                        </div>
                      </td>
                      <td className="whitespace-nowrap text-slate-400">{fmtTime(r.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card p-5">
          <h2 className="text-sm font-semibold text-slate-200">Latest Discovered Assets</h2>
          {data.latest_domains.length === 0 && data.latest_subdomains.length === 0 && data.latest_ip_addresses.length === 0 ? (
            <p className="mt-3 text-[12px] leading-relaxed text-slate-500">
              {hasScans
                ? "No assets discovered yet. Reconnaissance modules populate this list as they complete."
                : "Analyzed domains, subdomains and IP addresses will appear here once reconnaissance modules run."}
            </p>
          ) : (
            <div className="mt-3 space-y-4">
              {data.latest_domains.length > 0 && (
                <div>
                  <div className="label">Domains</div>
                  <ul className="space-y-1.5 text-[12px]">
                    {data.latest_domains.map((d) => (
                      <li key={d.name} className="flex items-start justify-between gap-2">
                        <span className="min-w-0">
                          <span className="block truncate font-mono text-slate-300">{d.name}</span>
                          <span className="block truncate text-[11px] text-slate-500">
                            {d.registrar ?? "registrar unknown"}
                            {d.expiration_date ? ` · expires ${d.expiration_date.slice(0, 10)}` : ""}
                          </span>
                        </span>
                        <Link to={`/scans/${d.scan_id}`} className="shrink-0 text-blue-300">#{d.scan_id}</Link>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {data.latest_subdomains.length > 0 && (
                <div>
                  <div className="label">Subdomains</div>
                  <ul className="space-y-1 text-[12px]">
                    {data.latest_subdomains.map((sd) => (
                      <li key={`${sd.scan_id}-${sd.hostname}`} className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-slate-300">{sd.hostname}</span>
                        <Link to={`/scans/${sd.scan_id}`} className="text-blue-300">#{sd.scan_id}</Link>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {data.latest_ip_addresses.length > 0 && (
                <div>
                  <div className="label">IP Addresses</div>
                  <ul className="space-y-1 text-[12px]">
                    {data.latest_ip_addresses.map((ip) => (
                      <li key={`${ip.scan_id}-${ip.ip}`} className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-slate-300">{ip.ip}</span>
                        <span className="truncate text-slate-500">{ip.asn_org ?? ""}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
