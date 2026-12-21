import { Route, Routes } from "react-router-dom";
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

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="scan/new" element={<NewScan />} />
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
        <Route path="settings" element={<Settings />} />
        <Route path="about" element={<About />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
