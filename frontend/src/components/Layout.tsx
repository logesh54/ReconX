import { useEffect, useState } from "react";
import { Link, NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  Cloud,
  Cpu,
  FileText,
  GitBranch,
  GitCompare,
  Globe,
  History,
  Info,
  LayoutDashboard,
  Link2,
  Lock,
  Mail,
  PlusCircle,
  Radar,
  Search,
  Server,
  Settings,
  Share2,
  Shield,
  Wrench,
} from "lucide-react";
import { api } from "../api";
import type { Health } from "../types";

interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  end?: boolean;
}

const NAV: { section: string; items: NavItem[] }[] = [
  {
    section: "Overview",
    items: [
      { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
      { to: "/scan/new", label: "New Reconnaissance", icon: PlusCircle },
      { to: "/scans", label: "Scan History", icon: History },
    ],
  },
  {
    section: "Intelligence",
    items: [
      { to: "/intel/domain", label: "Domain Intelligence", icon: Globe },
      { to: "/intel/ip", label: "IP Intelligence", icon: Server },
      { to: "/intel/subdomains", label: "Subdomain Discovery", icon: GitBranch },
      { to: "/intel/dns", label: "DNS Intelligence", icon: Search },
      { to: "/intel/waf", label: "WAF Detection", icon: Shield },
      { to: "/intel/cdn", label: "CDN Detection", icon: Cloud },
      { to: "/intel/technology", label: "Technology Fingerprinting", icon: Cpu },
      { to: "/intel/tls", label: "TLS/SSL Analysis", icon: Lock },
      { to: "/intel/email", label: "Email Security", icon: Mail },
      { to: "/intel/related", label: "Related Assets", icon: Link2 },
    ],
  },
  {
    section: "Explore",
    items: [
      { to: "/graph", label: "Infrastructure Graph", icon: Share2 },
      { to: "/compare", label: "Scan Comparison", icon: GitCompare },
      { to: "/reports", label: "Reports", icon: FileText },
    ],
  },
  {
    section: "System",
    items: [
      { to: "/settings", label: "Settings", icon: Settings },
      { to: "/about", label: "About ReconX", icon: Info },
    ],
  },
];

export default function Layout() {
  const [health, setHealth] = useState<Health | null>(null);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    let stop = false;
    const tick = async () => {
      try {
        const h = await api.health();
        if (!stop) {
          setHealth(h);
          setOffline(false);
        }
      } catch {
        if (!stop) setOffline(true);
      }
    };
    tick();
    const id = setInterval(tick, 15000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, []);

  return (
    <div className="flex min-h-screen bg-navy-950 text-slate-200">
      <aside className="fixed inset-y-0 left-0 z-20 flex w-64 flex-col border-r border-line bg-[#070c17]">
        <Link to="/" className="flex items-center gap-3 border-b border-line px-5 py-4">
          <span className="flex h-9 w-9 items-center justify-center rounded-lg border border-blue-500/30 bg-blue-500/15 text-blue-300">
            <Radar className="h-5 w-5" />
          </span>
          <span>
            <span className="block text-sm font-bold tracking-wide text-slate-100">
              Recon<span className="text-blue-400">X</span>
            </span>
            <span className="block text-[10px] uppercase tracking-[0.16em] text-slate-500">
              Domain &amp; IP Intelligence
            </span>
          </span>
        </Link>

        <nav className="flex-1 overflow-y-auto px-3 py-3">
          {NAV.map((group) => (
            <div key={group.section} className="mb-4">
              <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
                {group.section}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    className={({ isActive }) =>
                      `flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13px] transition-colors ${
                        isActive
                          ? "bg-blue-500/15 font-medium text-blue-200"
                          : "text-slate-400 hover:bg-navy-800/70 hover:text-slate-200"
                      }`
                    }
                  >
                    <item.icon className="h-4 w-4 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>

        <div className="border-t border-line px-4 py-3 text-[11px] text-slate-500">
          <div className="flex items-center gap-2">
            <Wrench className="h-3.5 w-3.5" />
            <span>ReconX {health?.version ?? "0.7.0"} · Phase {health?.phase ?? 7}</span>
          </div>
        </div>
      </aside>

      <div className="ml-64 flex min-h-screen min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-10 flex h-12 items-center justify-between border-b border-line bg-navy-950/85 px-6 backdrop-blur">
          <div className="flex items-center gap-2 text-[12px] text-slate-500">
            <Activity className="h-3.5 w-3.5 text-blue-400" />
            Local reconnaissance workspace
          </div>
          <div className="flex items-center gap-2 text-[12px]">
            <span
              className={`inline-block h-2 w-2 rounded-full ${
                offline ? "bg-red-500" : health ? "bg-emerald-400" : "bg-slate-600"
              }`}
            />
            <span className={offline ? "text-red-300" : "text-slate-400"}>
              {offline
                ? "Backend offline"
                : health
                  ? `Backend online · ${health.orchestrator.active_scans} active scan${health.orchestrator.active_scans === 1 ? "" : "s"}`
                  : "Connecting…"}
            </span>
          </div>
        </header>
        <main className="flex-1 p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
