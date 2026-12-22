import type { ReactNode } from "react";
import { Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./AuthContext";
import { WorkspaceProvider, useWorkspace } from "./WorkspaceContext";
import { Spinner } from "./components/ui";
import Layout from "./components/Layout";
import Dashboard from "./pages/Dashboard";
import NewScan from "./pages/NewScan";
import ScanHistory from "./pages/ScanHistory";
import ScanDetail from "./pages/ScanDetail";
import GraphPage from "./pages/GraphPage";
import Reports from "./pages/Reports";
import Settings from "./pages/Settings";
import About from "./pages/About";
import DomainIntelPage from "./pages/DomainIntelPage";
import DnsIntelPage from "./pages/DnsIntelPage";
import SubdomainsIntelPage from "./pages/SubdomainsIntelPage";
import IpIntelPage from "./pages/IpIntelPage";
import WafIntelPage from "./pages/WafIntelPage";
import SecurityHeadersIntelPage from "./pages/SecurityHeadersIntelPage";
import CdnIntelPage from "./pages/CdnIntelPage";
import TechnologyIntelPage from "./pages/TechnologyIntelPage";
import TlsIntelPage from "./pages/TlsIntelPage";
import EmailIntelPage from "./pages/EmailIntelPage";
import RelatedAssetsIntelPage from "./pages/RelatedAssetsIntelPage";
import ComparePage from "./pages/ComparePage";
import NotFound from "./pages/NotFound";
import AccessDenied from "./pages/AccessDenied";
import AdminPage from "./pages/AdminPage";
import AccountPage from "./pages/AccountPage";

function RequireWrite({ children }: { children: ReactNode }) {
  const { canWrite } = useWorkspace();
  if (!canWrite) {
    return (
      <AccessDenied
        title="Read-only access"
        message="Your role cannot create or modify reconnaissance data in this workspace."
      />
    );
  }
  return <>{children}</>;
}

function RequireSuperAdmin({ children }: { children: ReactNode }) {
  const { isSuperAdmin } = useWorkspace();
  if (!isSuperAdmin) {
    return (
      <AccessDenied
        title="Administrator access required"
        message="Global settings are restricted to Super Admin users."
      />
    );
  }
  return <>{children}</>;
}

function RequireAdmin({ children }: { children: ReactNode }) {
  const { canAdmin } = useWorkspace();
  if (!canAdmin) {
    return (
      <AccessDenied
        title="Administrator access required"
        message="Workspace administration is limited to Super Admins and Client Admins."
      />
    );
  }
  return <>{children}</>;
}

function AuthenticatedApp() {
  return (
    <WorkspaceProvider>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route
            path="scan/new"
            element={
              <RequireWrite>
                <NewScan />
              </RequireWrite>
            }
          />
          <Route path="scans" element={<ScanHistory />} />
          <Route path="scans/:id" element={<ScanDetail />} />
          <Route path="intel/domain" element={<DomainIntelPage />} />
          <Route path="intel/ip" element={<IpIntelPage />} />
          <Route path="intel/subdomains" element={<SubdomainsIntelPage />} />
          <Route path="intel/dns" element={<DnsIntelPage />} />
          <Route path="intel/waf" element={<WafIntelPage />} />
          <Route path="intel/security-headers" element={<SecurityHeadersIntelPage />} />
          <Route path="intel/cdn" element={<CdnIntelPage />} />
          <Route path="intel/technology" element={<TechnologyIntelPage />} />
          <Route path="intel/tls" element={<TlsIntelPage />} />
          <Route path="intel/email" element={<EmailIntelPage />} />
          <Route path="intel/related" element={<RelatedAssetsIntelPage />} />
          <Route path="graph" element={<GraphPage />} />
          <Route path="compare" element={<ComparePage />} />
          <Route path="reports" element={<Reports />} />
          <Route
            path="admin"
            element={
              <RequireAdmin>
                <AdminPage />
              </RequireAdmin>
            }
          />
          <Route
            path="settings"
            element={
              <RequireSuperAdmin>
                <Settings />
              </RequireSuperAdmin>
            }
          />
          <Route path="account" element={<AccountPage />} />
          <Route path="about" element={<About />} />
          <Route path="access-denied" element={<AccessDenied />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </WorkspaceProvider>
  );
}

function Root() {
  const { status, sessionMessage } = useAuth();
  if (status === "loading") {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Spinner label="Opening local session…" />
      </div>
    );
  }
  if (status === "unauthenticated") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-navy-950 px-4">
        <div className="card max-w-md p-6 text-center">
          <h1 className="mb-2 text-base font-semibold text-slate-100">ReconX local access</h1>
          <p className="text-[13px] leading-relaxed text-slate-400">
            {sessionMessage ?? "Unable to open the local ReconX session. Run this dashboard on the ReconX host."}
          </p>
        </div>
      </div>
    );
  }
  return <AuthenticatedApp />;
}

export default function App() {
  return (
    <AuthProvider>
      <Root />
    </AuthProvider>
  );
}
