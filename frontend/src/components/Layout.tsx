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
  KeyRound,
  LayoutDashboard,
  Link2,
  Lock,
  LogOut,
  Mail,
  Menu,
  PlusCircle,
  Radar,
  Search,
  Server,
  Settings,
  Share2,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  UserCog,
  Wrench,
  X,
} from "lucide-react";
import { api } from "../api";
import type { Health } from "../types";
import { useAuth } from "../AuthContext";
import { useWorkspace } from "../WorkspaceContext";

interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  end?: boolean;
  requires?: "write" | "admin" | "superadmin";
}

const NAV: { section: string; items: NavItem[] }[] = [
  {
    section: "Overview",
    items: [
      { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
      { to: "/scan/new", label: "New Reconnaissance", icon: PlusCircle, requires: "write" },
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
      { to: "/intel/security-headers", label: "Security Headers", icon: ShieldCheck },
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
      { to: "/admin", label: "Administration", icon: UserCog, requires: "admin" },
      { to: "/settings", label: "Settings", icon: Settings, requires: "superadmin" },
      { to: "/account", label: "Account & Password", icon: KeyRound },
      { to: "/about", label: "About ReconX", icon: Info },
    ],
  },
];

export default function Layout() {
  const { user, logout } = useAuth();
  const {
    clients,
    client,
    project,
    roleLabel,
    workspaceKey,
    isSuperAdmin,
    canWrite,
    canAdmin,
    selectClient,
    selectProject,
  } = useWorkspace();
  const [health, setHealth] = useState<Health | null>(null);
  const [offline, setOffline] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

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
    void tick();
    const id = setInterval(() => void tick(), 15000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, []);

  const visibleNav = NAV.map((group) => ({
    ...group,
    items: group.items.filter((item) => {
      if (item.requires === "write") return canWrite;
      if (item.requires === "admin") return canAdmin;
      if (item.requires === "superadmin") return isSuperAdmin;
      return true;
    }),
  })).filter((g) => g.items.length > 0);

  return (
    <div className="flex min-h-screen bg-navy-950 text-slate-200">
      {menuOpen && (
        <button
          type="button"
          aria-label="Close navigation menu"
          className="fixed inset-0 z-20 bg-black/60 lg:hidden"
          onClick={() => setMenuOpen(false)}
        />
      )}
      <aside
        className={`fixed inset-y-0 z-30 flex w-64 flex-col border-r border-line bg-[#070c17] transition-[left] lg:left-0 ${
          menuOpen ? "left-0" : "-left-64"
        }`}
      >
        <button
          type="button"
          aria-label="Close navigation menu"
          className="absolute right-3 top-4 rounded-md p-1.5 text-slate-400 hover:bg-navy-800 hover:text-slate-100 lg:hidden"
          onClick={() => setMenuOpen(false)}
        >
          <X className="h-4 w-4" />
        </button>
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
          {visibleNav.map((group) => (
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
                    onClick={() => setMenuOpen(false)}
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
            <span>
              ReconX {health?.version ?? "0.9.0"} · Phase {health?.phase ?? 9}
            </span>
          </div>
        </div>
      </aside>

      <div className="flex min-h-screen min-w-0 flex-1 flex-col lg:ml-64">
        <header className="sticky top-0 z-10 flex min-h-12 flex-wrap items-center justify-between gap-2 border-b border-line bg-navy-950/85 px-4 py-2 backdrop-blur lg:px-6">
          <div className="flex min-w-0 items-center gap-2 text-[12px] text-slate-500">
            <button
              type="button"
              aria-label="Open navigation menu"
              className="rounded-md p-1.5 text-slate-300 hover:bg-navy-800 hover:text-slate-100 lg:hidden"
              onClick={() => setMenuOpen(true)}
            >
              <Menu className="h-4 w-4" />
            </button>
            <Activity className="hidden h-3.5 w-3.5 shrink-0 text-blue-400 sm:block" />
            <span className="hidden truncate sm:inline">{roleLabel}</span>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-[12px]">
            <select
              id="workspace-client"
              className="input max-w-[170px] py-1 text-[12px]"
              value={client.client_id}
              onChange={(e) => selectClient(Number(e.target.value))}
              aria-label="Client workspace"
            >
              {clients.map((c) => (
                <option key={c.client_id} value={c.client_id}>
                  {c.client_name}
                </option>
              ))}
            </select>
            <select
              id="workspace-project"
              className="input max-w-[170px] py-1 text-[12px]"
              value={project.project_id}
              onChange={(e) => selectProject(Number(e.target.value))}
              aria-label="Project"
            >
              {client.projects.map((p) => (
                <option key={p.project_id} value={p.project_id}>
                  {p.project_name}
                </option>
              ))}
            </select>

            <div className="hidden items-center gap-2 border-l border-line pl-2 text-[11px] text-slate-400 md:flex">
              <SlidersHorizontal className="h-3.5 w-3.5 text-slate-500" />
              <span className="max-w-[140px] truncate">{user?.display_name || user?.username}</span>
            </div>
            <button
              type="button"
              className="btn px-2 py-1 text-[11px]"
              title="Sign out"
              onClick={() => void logout()}
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Sign out</span>
            </button>

            <span
              className={`inline-block h-2 w-2 rounded-full ${
                offline ? "bg-red-500" : health ? "bg-emerald-400" : "bg-slate-600"
              }`}
            />
            <span className={`hidden lg:inline ${offline ? "text-red-300" : "text-slate-400"}`}>
              {offline
                ? "Backend offline"
                : health
                  ? `Online · ${health.orchestrator.active_scans} active`
                  : "Connecting…"}
            </span>
          </div>
        </header>
        <main className="min-w-0 flex-1 p-4 lg:p-6">
          <div key={workspaceKey}>
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
