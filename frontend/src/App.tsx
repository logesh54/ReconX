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
import IntelPage from "./pages/IntelPage";
import NotFound from "./pages/NotFound";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="scan/new" element={<NewScan />} />
        <Route path="scans" element={<ScanHistory />} />
        <Route path="scans/:id" element={<ScanDetail />} />
        <Route
          path="intel/domain"
          element={<IntelPage title="Domain Intelligence" description="RDAP registration data, registrar, dates and nameservers." phase={2} />}
        />
        <Route
          path="intel/ip"
          element={<IntelPage title="IP Intelligence" description="ASN, ownership, network prefix, geo and reverse DNS for observed IPs." phase={3} />}
        />
        <Route
          path="intel/subdomains"
          element={<IntelPage title="Subdomain Discovery" description="Passive subdomain enumeration, DNS resolution and wildcard detection." phase={3} />}
        />
        <Route
          path="intel/dns"
          element={<IntelPage title="DNS Intelligence" description="A, AAAA, MX, NS, TXT, SOA, CAA, PTR and SRV records with raw responses." phase={2} />}
        />
        <Route
          path="intel/waf"
          element={<IntelPage title="WAF Detection" description="WAF provider identification with evidence and confidence." phase={4} />}
        />
        <Route
          path="intel/cdn"
          element={<IntelPage title="CDN Detection" description="CDN provider indicators from CNAME, headers and ASN ownership." phase={4} />}
        />
        <Route
          path="intel/technology"
          element={<IntelPage title="Technology Fingerprinting" description="Web servers, frameworks, CMS and libraries with supporting evidence." phase={4} />}
        />
        <Route
          path="intel/tls"
          element={<IntelPage title="TLS/SSL Analysis" description="Certificate metadata, chain, protocols and cipher configuration." phase={5} />}
        />
        <Route
          path="intel/email"
          element={<IntelPage title="Email Security" description="SPF, DMARC, DKIM, MX and DNSSEC indicators for the target domain." phase={5} />}
        />
        <Route
          path="intel/related"
          element={<IntelPage title="Related Assets" description="Certificate-transparency and registration-linked assets with evidence." phase={6} />}
        />
        <Route path="graph" element={<GraphPage />} />
        <Route path="reports" element={<Reports />} />
        <Route path="settings" element={<Settings />} />
        <Route path="about" element={<About />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
