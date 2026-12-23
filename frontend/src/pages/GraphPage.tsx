import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  getViewportForBounds,
  type Edge,
  type Node,
  type NodeProps,
  type ReactFlowInstance,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Activity,
  Cloud,
  Cpu,
  Download,
  GitBranch,
  Globe,
  Link2,
  List,
  Radar,
  Search,
  Server,
  Shield,
  ShieldCheck,
  X,
  type LucideIcon,
} from "lucide-react";
import { api } from "../api";
import type { GraphEdge, GraphNode, Scan, ScanGraph } from "../types";
import { EmptyState, ErrorBox, PageHeader, Spinner, fmtTime } from "../components/ui";

type AssetNodeData = {
  label: string;
  graphType: string;
  subtitle: string;
  dimmed: boolean;
  accent: string;
  bg: string;
  border: string;
};

type AssetNode = Node<AssetNodeData, "asset">;

interface TypeStyle {
  label: string;
  color: string;
  bg: string;
  border: string;
  icon: LucideIcon;
}

const TYPE_ORDER = [
  "target",
  "subdomain",
  "ip",
  "port",
  "cdn",
  "waf",
  "technology",
  "certificate",
  "related",
];

const TYPE_STYLES: Record<string, TypeStyle> = {
  target: { label: "Target", color: "#93c5fd", bg: "#102a5c", border: "#3b82f6", icon: Radar },
  subdomain: { label: "Subdomain", color: "#7dd3fc", bg: "#0b1e33", border: "#1d7fb8", icon: GitBranch },
  ip: { label: "IP address", color: "#67e8f9", bg: "#0b2530", border: "#0891b2", icon: Server },
  port: { label: "Open port", color: "#fde047", bg: "#2a2308", border: "#a16207", icon: Activity },
  cdn: { label: "CDN", color: "#38bdf8", bg: "#082f49", border: "#0284c7", icon: Cloud },
  waf: { label: "WAF", color: "#fdba74", bg: "#3b1a09", border: "#c2410c", icon: Shield },
  technology: { label: "Technology", color: "#c4b5fd", bg: "#241342", border: "#7c3aed", icon: Cpu },
  certificate: { label: "Certificate", color: "#6ee7b7", bg: "#052e22", border: "#059669", icon: ShieldCheck },
  related: { label: "Related asset", color: "#f9a8d4", bg: "#3b0d28", border: "#be185d", icon: Link2 },
};
const FALLBACK_STYLE: TypeStyle = {
  label: "Asset",
  color: "#cbd5e1",
  bg: "#111827",
  border: "#475569",
  icon: Globe,
};

const INTEL_ROUTE: Record<string, string> = {
  subdomain: "/intel/subdomains",
  ip: "/intel/ip",
  port: "/intel/ports",
  cdn: "/intel/cdn",
  waf: "/intel/waf",
  technology: "/intel/technology",
  certificate: "/intel/tls",
  related: "/intel/related",
};

function styleFor(type: string): TypeStyle {
  return TYPE_STYLES[type] ?? FALLBACK_STYLE;
}

function typeRank(type: string): number {
  const i = TYPE_ORDER.indexOf(type);
  return i === -1 ? TYPE_ORDER.length : i;
}

function isUnresolvedSubdomain(n: GraphNode): boolean {
  return n.type === "subdomain" && String(n.data?.dns_status ?? "") !== "resolved";
}

function nodeSubtitle(n: GraphNode): string {
  const d = n.data ?? {};
  switch (n.type) {
    case "target":
      return `${String(d.kind ?? "target")} · root target`;
    case "subdomain": {
      const status = String(d.dns_status ?? "unknown");
      const sources = Array.isArray(d.sources) ? d.sources.length : 0;
      return `DNS ${status}${sources ? ` · ${sources} source${sources === 1 ? "" : "s"}` : ""}`;
    }
    case "ip": {
      const org = d.asn_org ?? d.cloud_provider ?? d.asn;
      const country = d.country ? String(d.country) : "";
      const orgText = org ? String(org) : "";
      const showCountry = country && !orgText.toUpperCase().includes(country.toUpperCase());
      const bits = [orgText, showCountry ? country : ""].filter(Boolean);
      return bits.length ? bits.join(" · ") : "IP address";
    }
    case "port": {
      const hosts = typeof d.host_count === "number"
        ? d.host_count
        : Array.isArray(d.ips) ? d.ips.length : 0;
      const services = Array.isArray(d.services) ? d.services.map(String) : [d.service].filter(Boolean).map(String);
      const products = Array.isArray(d.products) ? d.products.map(String) : [d.product].filter(Boolean).map(String);
      const versions = Array.isArray(d.versions) ? d.versions.map(String) : [d.version].filter(Boolean).map(String);
      const bits = [
        hosts > 1 ? `${hosts} hosts` : "",
        services.join(" / "),
        products.length ? `${products.join(" / ")}${versions.length === 1 ? ` ${versions[0]}` : ""}` : versions.join(" / "),
      ].filter(Boolean);
      return bits.length ? bits.join(" · ") : `${String(d.state ?? "open")} port`;
    }
    case "certificate": {
      const bits = [d.issuer, d.valid_until ? `until ${fmtTime(String(d.valid_until))}` : ""].filter(Boolean);
      return bits.length ? bits.map(String).join(" · ") : "TLS certificate";
    }
    case "technology": {
      const bits = [d.category, d.version].filter(Boolean);
      return bits.length ? bits.map(String).join(" · ") : "technology";
    }
    case "cdn":
    case "waf":
      return String(d.provider ?? n.type);
    case "related": {
      const bits = [d.asset_type, d.relationship].filter(Boolean);
      return bits.length ? bits.map(String).join(" · ") : "related asset";
    }
    default:
      return n.type;
  }
}

function formatValue(value: unknown): string {
  if (value === null || value === undefined || value === "") return "—";
  if (Array.isArray(value)) return value.length ? value.map((v) => formatValue(v)).join(", ") : "—";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }
  return String(value);
}

function prettyKey(key: string): string {
  const special: Record<string, string> = {
    dns_status: "DNS status",
    ips: "Exposing IPs",
    host_count: "Host count",
    services: "Services",
    products: "Products",
    versions: "Versions",
    states: "States",
    asn_org: "ASN organization",
    cloud_provider: "Cloud provider",
    asset_type: "Asset type",
    discovery_source: "Discovery source",
    relationship_type: "Relationship",
    valid_until: "Valid until",
    scan_id: "Scan ID",
    sanitized: "SANs",
  };
  if (special[key]) return special[key];
  return key.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function relationLabel(rel: string): string {
  return rel.replace(/_/g, " ");
}

function relationColor(rel: string): string {
  switch (rel) {
    case "subdomain_of":
      return "#38bdf8";
    case "resolves_to":
      return "#22d3ee";
    case "served_via_cdn":
      return "#0ea5e9";
    case "protected_by_waf":
      return "#fb923c";
    case "uses_technology":
      return "#a78bfa";
    case "presents_certificate":
      return "#34d399";
    case "exposes":
      return "#fbbf24";
    default:
      return "#f472b6";
  }
}

function matchesSearch(n: GraphNode, query: string): boolean {
  if (!query) return true;
  const haystack = `${n.label} ${n.type} ${nodeSubtitle(n)} ${JSON.stringify(n.data ?? {})}`.toLowerCase();
  return haystack.includes(query);
}

const NODE_W = 214;
const NODE_H = 68;
const H_GAP = 26;
const V_GAP = 20;
const LAYER_GAP = 150;
const MAX_ROWS_PER_LAYER = 12;

function computeLayout(nodes: GraphNode[], edges: GraphEdge[]): Map<string, { x: number; y: number }> {
  const ids = new Set(nodes.map((n) => n.id));
  const typeById = new Map(nodes.map((n) => [n.id, n.type]));
  const layer = new Map<string, number>();
  for (const n of nodes) layer.set(n.id, n.type === "target" ? 0 : 1);

  // Directed evidence edges flow outward: target -> subdomains/related -> IPs ->
  // ports, with CDN/WAF/tech/cert attached to their host. Relax layers up to a small
  // depth so disconnected or cyclic data still lays out cleanly.
  for (let iter = 0; iter < Math.min(nodes.length + 1, 10); iter += 1) {
    let changed = false;
    for (const e of edges) {
      if (!ids.has(e.source) || !ids.has(e.target)) continue;
      if (typeById.get(e.target) === "target") continue;
      const cand = (layer.get(e.source) ?? 0) + 1;
      if (cand > (layer.get(e.target) ?? 1) && cand <= 8) {
        layer.set(e.target, cand);
        changed = true;
      }
    }
    if (!changed) break;
  }

  const positions = new Map<string, { x: number; y: number }>();
  const layers = new Map<number, GraphNode[]>();
  for (const n of nodes) {
    const key = layer.get(n.id) ?? 1;
    const arr = layers.get(key) ?? [];
    arr.push(n);
    layers.set(key, arr);
  }
  let xCursor = 0;
  for (const layerNumber of [...layers.keys()].sort((a, b) => a - b)) {
    const list = (layers.get(layerNumber) ?? []).slice().sort((a, b) => {
      const tr = typeRank(a.type) - typeRank(b.type);
      return tr !== 0 ? tr : a.label.localeCompare(b.label);
    });
    const cols = Math.max(1, Math.ceil(list.length / MAX_ROWS_PER_LAYER));
    const rows = Math.ceil(list.length / cols);
    const width = cols * (NODE_W + H_GAP) - H_GAP;
    list.forEach((n, i) => {
      const col = Math.floor(i / rows);
      const row = i % rows;
      positions.set(n.id, {
        x: xCursor + col * (NODE_W + H_GAP),
        y: (row - (rows - 1) / 2) * (NODE_H + V_GAP),
      });
    });
    xCursor += width + LAYER_GAP;
  }
  return positions;
}

function AssetNodeCard({ data, selected }: NodeProps<AssetNode>) {
  const meta = styleFor(String(data.graphType));
  const Icon = meta.icon;
  return (
    <div
      className={`group flex w-[214px] cursor-pointer items-start gap-2.5 rounded-xl border px-3 py-2 text-left shadow-lg shadow-black/30 transition-all ${
        data.dimmed ? "opacity-40" : "opacity-100"
      } ${selected ? "ring-2 ring-blue-300/80" : "hover:border-blue-300/70"}`}
      style={{
        background: data.bg,
        borderColor: data.border,
        boxShadow: selected ? `0 0 0 1px ${meta.color}, 0 0 22px ${meta.border}66` : undefined,
      }}
      title={`${meta.label}: ${data.label} — ${data.subtitle}`}
    >
      <Handle type="target" position={Position.Left} isConnectable={false} className="!h-2 !w-2 !border-0 !bg-transparent !opacity-0" />
      <Handle type="source" position={Position.Right} isConnectable={false} className="!h-2 !w-2 !border-0 !bg-transparent !opacity-0" />
      <span
        className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border"
        style={{ background: `${meta.border}33`, borderColor: `${meta.border}88`, color: meta.color }}
      >
        <Icon className="h-3.5 w-3.5" />
      </span>
      <span className="min-w-0 flex-1">
        <span className="flex items-center gap-1.5">
          <span
            className="truncate text-[9px] font-semibold uppercase tracking-[0.1em]"
            style={{ color: meta.color }}
          >
            {meta.label}
          </span>
          {data.graphType === "subdomain" && data.subtitle.startsWith("DNS resolved") ? (
            <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" title="Resolved" />
          ) : null}
        </span>
        <span className="block truncate text-[11.5px] font-semibold text-slate-100" title={String(data.label)}>
          {String(data.label)}
        </span>
        <span className="block truncate text-[10px] text-slate-400" title={String(data.subtitle)}>
          {String(data.subtitle)}
        </span>
      </span>
    </div>
  );
}

const nodeTypes = { asset: AssetNodeCard };

function NodeDetails({
  node,
  graph,
  scanId,
  visibleIds,
  onSelect,
}: {
  node: GraphNode;
  graph: ScanGraph;
  scanId: number;
  visibleIds: Set<string>;
  onSelect: (id: string) => void;
}) {
  const meta = styleFor(node.type);
  const Icon = meta.icon;
  const nodeById = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph.nodes]);
  const { connections, hiddenConnections } = useMemo(() => {
    const rows: { edge: GraphEdge; other: GraphNode; direction: "in" | "out" }[] = [];
    let hidden = 0;
    for (const e of graph.edges) {
      let otherId: string | null = null;
      let direction: "in" | "out" = "out";
      if (e.source === node.id) otherId = e.target;
      else if (e.target === node.id) {
        otherId = e.source;
        direction = "in";
      }
      if (!otherId || !nodeById.has(otherId)) continue;
      if (!visibleIds.has(otherId)) {
        hidden += 1;
        continue;
      }
      rows.push({ edge: e, other: nodeById.get(otherId)!, direction });
    }
    return {
      connections: rows.sort((a, b) => a.edge.label.localeCompare(b.edge.label) || a.other.label.localeCompare(b.other.label)),
      hiddenConnections: hidden,
    };
  }, [graph.edges, node.id, nodeById, visibleIds]);

  const scalarPortKeys = node.type === "port" ? new Set(["state", "service", "product", "version"]) : new Set<string>();
  const properties = Object.entries(node.data ?? {}).filter(([k]) => {
    if (k === "kind" && node.type !== "target") return false;
    const plural = node.data?.[`${k}s`];
    if (scalarPortKeys.has(k) && Array.isArray(plural) && plural.length > 0) return false;
    return true;
  });
  const typePath =
    node.type === "target"
      ? node.data?.kind === "domain"
        ? "/intel/domain"
        : "/intel/ip"
      : INTEL_ROUTE[node.type] ?? "/scans";

  return (
    <div className="min-h-0">
      <div className="mb-3 flex items-start gap-2.5">
        <span
          className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border"
          style={{ background: `${meta.border}33`, borderColor: `${meta.border}aa`, color: meta.color }}
        >
          <Icon className="h-4 w-4" />
        </span>
        <div className="min-w-0">
          <div className="text-[10px] font-semibold uppercase tracking-[0.12em]" style={{ color: meta.color }}>
            {meta.label}
          </div>
          <div className="break-words text-sm font-semibold text-slate-100">{node.label}</div>
          <div className="mt-0.5 text-[11px] text-slate-400">{nodeSubtitle(node)}</div>
        </div>
      </div>

      <div className="mb-3 flex flex-wrap gap-2">
        <Link to={`/scans/${scanId}`} className="btn px-2.5 py-1 text-[11px]">
          Open scan #{scanId}
        </Link>
        <Link to={typePath} className="btn px-2.5 py-1 text-[11px]">
          Open {meta.label.toLowerCase()} view
        </Link>
      </div>

      {properties.length > 0 ? (
        <div className="mb-4 rounded-lg border border-line bg-navy-900/60 p-3">
          <div className="mb-2 text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">
            Node content
          </div>
          <dl className="grid grid-cols-[112px_minmax(0,1fr)] gap-x-2 gap-y-1.5 text-[11px]">
            {properties.map(([key, value]) => (
              <div key={key} className="contents">
                <dt className="truncate text-slate-500" title={prettyKey(key)}>
                  {prettyKey(key)}
                </dt>
                <dd className="break-words font-mono text-[10.5px] text-slate-200">{formatValue(value)}</dd>
              </div>
            ))}
          </dl>
        </div>
      ) : null}

      <div className="mb-2 flex items-center justify-between">
        <span className="text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">
          Connections ({connections.length})
        </span>
        {hiddenConnections > 0 && (
          <span className="text-[10px] text-slate-500">{hiddenConnections} hidden by filters</span>
        )}
      </div>
      {connections.length === 0 ? (
        <p className="mb-3 text-[11px] text-slate-500">No connected evidence nodes.</p>
      ) : (
        <div className="mb-3 max-h-44 space-y-1 overflow-y-auto pr-1">
          {connections.map(({ edge, other, direction }) => {
            const otherMeta = styleFor(other.type);
            return (
              <button
                key={edge.id}
                type="button"
                onClick={() => onSelect(other.id)}
                className="flex w-full items-center gap-2 rounded-lg border border-line px-2 py-1.5 text-left text-[11px] transition-colors hover:border-blue-400/60 hover:bg-blue-500/10"
                title={`${relationLabel(edge.label)} → ${other.label}`}
              >
                <span
                  className="h-2 w-2 shrink-0 rounded-full"
                  style={{ background: relationColor(edge.label) }}
                />
                <span className="shrink-0 font-mono text-[10px] text-slate-500">
                  {direction === "out" ? "→" : "←"} {relationLabel(edge.label)}
                </span>
                <span className="min-w-0 flex-1 truncate" style={{ color: otherMeta.color }}>
                  {other.label}
                </span>
              </button>
            );
          })}
        </div>
      )}
      <p className="text-[10px] leading-relaxed text-slate-600">
        Relationships are evidence-derived only. Edge evidence:{" "}
        {[...new Set(connections.map((c) => String(c.edge.data?.evidence ?? "")))]
          .filter(Boolean)
          .map(relationLabel)
          .join(", ") || "—"}
      </p>
    </div>
  );
}

export default function GraphPage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [scanId, setScanId] = useState<number | null>(null);
  const [graph, setGraph] = useState<ScanGraph | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [enabledTypes, setEnabledTypes] = useState<Record<string, boolean>>({});
  const [showUnresolved, setShowUnresolved] = useState(false);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);
  const [panelOpen, setPanelOpen] = useState(false);
  const [panelTab, setPanelTab] = useState<"details" | "directory">("details");
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const rfRef = useRef<ReactFlowInstance<AssetNode, Edge> | null>(null);
  const [rfReady, setRfReady] = useState(false);

  useEffect(() => {
    api
      .scans(50)
      .then((res) => {
        setScans(res.items);
        const first = res.items.find((s) => s.status === "completed") ?? res.items[0];
        if (first) setScanId(first.id);
        setLoading(false);
      })
      .catch((e) => {
        setError(e instanceof Error ? e.message : String(e));
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    if (scanId === null) return;
    setGraph(null);
    setError(null);
    setSelectedId(null);
    api
      .scanGraph(scanId)
      .then((g) => {
        const next: Record<string, boolean> = {};
        for (const n of g.nodes) next[n.type] = true;
        setEnabledTypes(next);
        setShowUnresolved(g.nodes.filter(isUnresolvedSubdomain).length <= 25);
        setSearch("");
        setSelectedId(null);
        setHoveredEdgeId(null);
        setPanelOpen(false);
        setPanelTab("details");
        setGraph(g);
      })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
  }, [scanId]);

  const typesPresent = useMemo(() => {
    if (!graph) return [] as { type: string; total: number; hidden: number }[];
    const counts = new Map<string, { total: number; hidden: number }>();
    for (const n of graph.nodes) {
      const row = counts.get(n.type) ?? { total: 0, hidden: 0 };
      row.total += 1;
      if (isUnresolvedSubdomain(n)) row.hidden += 1;
      counts.set(n.type, row);
    }
    return [...counts.entries()]
      .map(([type, c]) => ({ type, ...c }))
      .sort((a, b) => typeRank(a.type) - typeRank(b.type));
  }, [graph]);

  const unresolvedTotal = useMemo(
    () => (graph ? graph.nodes.filter(isUnresolvedSubdomain).length : 0),
    [graph],
  );

  const searchQuery = search.trim().toLowerCase();

  const visibleNodes = useMemo(() => {
    if (!graph) return [] as GraphNode[];
    return graph.nodes.filter((n) => {
      if (enabledTypes[n.type] === false) return false;
      const matches = matchesSearch(n, searchQuery);
      if (!matches) return false;
      if (isUnresolvedSubdomain(n) && !showUnresolved && !searchQuery) return false;
      return true;
    });
  }, [graph, enabledTypes, searchQuery, showUnresolved]);

  const visibleIds = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const visibleEdges = useMemo(() => {
    if (!graph) return [] as GraphEdge[];
    return graph.edges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target));
  }, [graph, visibleIds]);

  const positions = useMemo(
    () => computeLayout(visibleNodes, visibleEdges),
    [visibleNodes, visibleEdges],
  );

  const selectedNode = useMemo(
    () => graph?.nodes.find((n) => n.id === selectedId) ?? null,
    [graph, selectedId],
  );

  const neighbors = useMemo(() => {
    const set = new Set<string>();
    if (!selectedId || !graph) return set;
    set.add(selectedId);
    for (const e of graph.edges) {
      if (e.source === selectedId) set.add(e.target);
      if (e.target === selectedId) set.add(e.source);
    }
    return set;
  }, [graph, selectedId]);

  const rfNodes = useMemo<AssetNode[]>(() => {
    return visibleNodes.map((n) => {
      const meta = styleFor(n.type);
      return {
        id: n.id,
        type: "asset" as const,
        position: positions.get(n.id) ?? { x: 0, y: 0 },
        selected: n.id === selectedId,
        draggable: false,
        data: {
          label: n.label,
          graphType: n.type,
          subtitle: nodeSubtitle(n),
          dimmed: Boolean(selectedId && !neighbors.has(n.id)),
          accent: meta.color,
          bg: meta.bg,
          border: meta.border,
        },
      };
    });
  }, [visibleNodes, positions, selectedId, neighbors]);

  const rfEdges = useMemo<Edge[]>(() => {
    const showAllLabels = visibleEdges.length <= 6;
    return visibleEdges.map((e) => {
      const color = relationColor(e.label);
      const active = Boolean(selectedId && (e.source === selectedId || e.target === selectedId));
      const dimmed = Boolean(selectedId && !active);
      const showLabel = hoveredEdgeId === e.id || (showAllLabels && !selectedId);
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        type: "smoothstep",
        label: showLabel ? relationLabel(e.label) : undefined,
        style: {
          stroke: color,
          strokeWidth: active ? 2.8 : 1.35,
          opacity: dimmed ? 0.1 : 0.85,
          strokeDasharray: e.label.startsWith("nameserver") || e.label.startsWith("mail") ? "5 4" : undefined,
        },
        markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
        labelStyle: { fill: color, fontSize: 10, fontWeight: 600 },
        labelBgStyle: { fill: "#0a1120", fillOpacity: 0.92 },
        labelBgPadding: [5, 2] as [number, number],
        labelBgBorderRadius: 4,
      };
    });
  }, [visibleEdges, selectedId, hoveredEdgeId]);

  const relationSummary = useMemo(() => {
    if (!graph) return [] as { label: string; count: number }[];
    const counts = new Map<string, number>();
    for (const e of visibleEdges) counts.set(e.label, (counts.get(e.label) ?? 0) + 1);
    return [...counts.entries()]
      .map(([label, count]) => ({ label, count }))
      .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
  }, [graph, visibleEdges]);

  const directory = useMemo(() => {
    return [...visibleNodes].sort((a, b) => {
      const tr = typeRank(a.type) - typeRank(b.type);
      return tr !== 0 ? tr : a.label.localeCompare(b.label);
    });
  }, [visibleNodes]);

  const layoutBounds = useMemo(() => {
    if (visibleNodes.length === 0) return null;
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const n of visibleNodes) {
      const p = positions.get(n.id);
      if (!p) continue;
      minX = Math.min(minX, p.x);
      minY = Math.min(minY, p.y);
      maxX = Math.max(maxX, p.x + NODE_W);
      maxY = Math.max(maxY, p.y + NODE_H);
    }
    if (!Number.isFinite(minX)) return null;
    return { x: minX, y: minY, width: maxX - minX, height: maxY - minY };
  }, [visibleNodes, positions]);

  const fitGraph = (duration = 250) => {
    const instance = rfRef.current;
    const container = canvasRef.current;
    if (!instance || !layoutBounds || !container) return;
    const width = container.clientWidth;
    const height = container.clientHeight;
    if (width <= 0 || height <= 0) return;
    const viewport = getViewportForBounds(layoutBounds, width, height, 0.05, 2.5, "8%");
    instance.setViewport(viewport, { duration });
  };

  useEffect(() => {
    if (!graph || !rfReady || !layoutBounds) return;
    let cancelled = false;
    const timers = [120, 420].map((delay) =>
      window.setTimeout(() => {
        if (cancelled) return;
        const instance = rfRef.current;
        const container = canvasRef.current;
        if (!instance || !container) return;
        const width = container.clientWidth;
        const height = container.clientHeight;
        if (width <= 0 || height <= 0) return;
        const viewport = getViewportForBounds(layoutBounds, width, height, 0.05, 2.5, "8%");
        instance.setViewport(viewport, { duration: delay === 120 ? 220 : 0 });
      }, delay),
    );
    return () => {
      cancelled = true;
      timers.forEach((t) => window.clearTimeout(t));
    };
  }, [graph, rfReady, layoutBounds, showUnresolved, panelOpen]);

  const selectNode = (id: string, center = false) => {
    setSelectedId(id);
    setPanelOpen(true);
    setPanelTab("details");
    const instance = rfRef.current;
    if (center && instance) {
      const pos = positions.get(id);
      if (pos) {
        const zoom = Math.max(0.7, Math.min(1.25, instance.getZoom()));
        instance.setCenter(pos.x + NODE_W / 2, pos.y + NODE_H / 2, {
          zoom,
          duration: 350,
        });
      }
    }
  };

  const exportJson = () => {
    if (!graph) return;
    const blob = new Blob([JSON.stringify(graph, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `reconx-graph-scan-${graph.scan_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const allTypesOn = typesPresent.every((t) => enabledTypes[t.type] !== false);

  return (
    <>
      <PageHeader
        title="Infrastructure Graph"
        subtitle="Evidence-derived relationships only — click any node to inspect its content, or use search and filters to navigate large graphs."
      >
        {scans.length > 0 && (
          <select
            className="input max-w-xs"
            value={scanId ?? ""}
            onChange={(e) => setScanId(Number(e.target.value))}
            aria-label="Select scan"
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} · {s.target} · {s.status}
              </option>
            ))}
          </select>
        )}
        <button type="button" className="btn" onClick={exportJson} disabled={!graph}>
          <Download className="h-4 w-4" /> Export JSON
        </button>
      </PageHeader>

      {error && <div className="mb-4"><ErrorBox message={error} /></div>}

      {loading ? (
        <Spinner label="Loading scans…" />
      ) : scans.length === 0 ? (
        <EmptyState icon={Radar} title="No scan data to graph yet">
          Run a scan first; the graph is built from stored evidence (target → subdomains → IPs → ASN).
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">New Reconnaissance</Link>
          </div>
        </EmptyState>
      ) : (
        <div className="card overflow-hidden">
          <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">
            <div className="relative min-w-[180px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                className="input !py-1.5 !pl-8 !pr-8 text-[12px]"
                placeholder="Search nodes, IPs, ports, technologies…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                aria-label="Search graph nodes"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => setSearch("")}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-200"
                  title="Clear search"
                  aria-label="Clear search"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            <button type="button" className="btn px-2.5 py-1 text-[11px]" onClick={() => fitGraph()}>
              Fit view
            </button>
            <button
              type="button"
              className={`btn px-2.5 py-1 text-[11px] ${panelOpen ? "!border-blue-400/70 !bg-blue-500/15 !text-blue-200" : ""}`}
              onClick={() => {
                if (panelOpen) {
                  setPanelOpen(false);
                } else {
                  setPanelOpen(true);
                  setPanelTab("directory");
                }
              }}
              aria-expanded={panelOpen}
              title={panelOpen ? "Close node explorer" : "Open node directory"}
            >
              <List className="h-3.5 w-3.5" /> Nodes ({visibleNodes.length})
            </button>
            <button
              type="button"
              className="btn px-2.5 py-1 text-[11px]"
              onClick={() => {
                const next: Record<string, boolean> = {};
                for (const t of typesPresent) next[t.type] = !allTypesOn;
                setEnabledTypes(next);
              }}
            >
              {allTypesOn ? "Hide all types" : "Show all types"}
            </button>
          </div>

          {graph && (
            <div className="flex flex-wrap items-center gap-1.5 border-b border-line bg-[#080f1d] px-4 py-2">
              {typesPresent.map(({ type, total, hidden }) => {
                const meta = styleFor(type);
                const on = enabledTypes[type] !== false;
                const Icon = meta.icon;
                return (
                  <button
                    key={type}
                    type="button"
                    aria-pressed={on}
                    onClick={() => setEnabledTypes((prev) => ({ ...prev, [type]: !on }))}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10.5px] transition-all ${
                      on ? "opacity-100" : "border-slate-700 bg-slate-900/40 text-slate-500 opacity-60"
                    }`}
                    style={on ? { borderColor: `${meta.border}aa`, background: `${meta.border}22`, color: meta.color } : undefined}
                    title={`${on ? "Hide" : "Show"} ${meta.label} nodes`}
                  >
                    <Icon className="h-3 w-3" />
                    {meta.label}
                    <span className="rounded-full bg-black/25 px-1.5 py-0.5 font-mono text-[9.5px]">
                      {total}{type === "subdomain" && hidden < total ? ` (${total - hidden} resolved)` : total === hidden && hidden > 0 ? " unresolved" : ""}
                    </span>
                  </button>
                );
              })}
              {unresolvedTotal > 0 && (
                <button
                  type="button"
                  aria-pressed={showUnresolved}
                  onClick={() => setShowUnresolved((v) => !v)}
                  className={`ml-auto inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10.5px] ${
                    showUnresolved
                      ? "border-amber-500/60 bg-amber-500/15 text-amber-200"
                      : "border-slate-700 bg-slate-900/40 text-slate-400"
                  }`}
                >
                  {showUnresolved ? "Hide" : "Show"} {unresolvedTotal} unresolved subdomain{unresolvedTotal === 1 ? "" : "s"}
                </button>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2 text-[11px] text-slate-400">
            <span>
              Scan #{scanId}
              {graph
                ? ` · showing ${visibleNodes.length} of ${graph.nodes.length} nodes, ${visibleEdges.length} of ${graph.edges.length} edges`
                : " · loading…"}
            </span>
            <span className="text-[10.5px] text-slate-500">{graph?.note}</span>
          </div>

          {graph ? (
            <div className="flex w-full flex-col overflow-hidden bg-[#070c17] lg:h-[680px] lg:flex-row">
              <div ref={canvasRef} className="relative h-[680px] w-full min-w-0 bg-[#070c17] lg:h-full lg:flex-1">
                {visibleNodes.length === 0 ? (
                  <div className="flex h-full flex-col items-center justify-center px-6 text-center">
                    <Search className="mb-3 h-7 w-7 text-slate-600" />
                    <div className="text-sm font-semibold text-slate-300">No nodes match the current filters</div>
                    <p className="mt-1 max-w-sm text-[12px] text-slate-500">
                      Clear the search, enable a node type, or show unresolved subdomains.
                    </p>
                  </div>
                ) : (
                  <ReactFlow
                    key={`${graph.scan_id}-${showUnresolved ? "all" : "resolved"}`}
                    nodes={rfNodes}
                    edges={rfEdges}
                    nodeTypes={nodeTypes}
                    onInit={(instance) => {
                      rfRef.current = instance;
                      setRfReady(true);
                    }}
                    onNodeClick={(_, node) => selectNode(node.id)}
                    onPaneClick={() => setSelectedId(null)}
                    onEdgeMouseEnter={(_, edge) => setHoveredEdgeId(edge.id)}
                    onEdgeMouseLeave={() => setHoveredEdgeId(null)}
                    minZoom={0.05}
                    maxZoom={2.5}
                    nodesDraggable={false}
                    nodesConnectable={false}
                    elementsSelectable
                    nodesFocusable
                    proOptions={{ hideAttribution: true }}
                  >
                    <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="#1b2a44" />
                    <Controls showInteractive={false} />
                    <MiniMap
                      pannable
                      zoomable
                      style={{ width: 132, height: 92 }}
                      bgColor="#0a1120"
                      nodeColor={(n) => styleFor(String((n.data as AssetNodeData | undefined)?.graphType ?? "")).border}
                      nodeStrokeColor="transparent"
                      maskColor="rgba(5,8,16,0.78)"
                    />
                  </ReactFlow>
                )}
                {visibleNodes.length > 0 && (
                  <div className="pointer-events-none absolute bottom-3 left-1/2 z-10 hidden -translate-x-1/2 rounded-full border border-line bg-[#0a1120]/90 px-3 py-1 text-[10px] text-slate-500 shadow-lg sm:block">
                    Click a node to inspect · scroll to zoom · drag background to pan
                  </div>
                )}
              </div>

              {panelOpen && (
                <aside className="flex max-h-[520px] w-full shrink-0 flex-col border-t border-line bg-[#0a1120] p-4 lg:h-full lg:max-h-none lg:w-[332px] lg:border-l lg:border-t-0">
                  <div className="mb-2 flex shrink-0 items-center justify-between">
                    <span className="text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-400">
                      Graph explorer
                    </span>
                    <button
                      type="button"
                      className="rounded-md p-1 text-slate-500 hover:bg-white/5 hover:text-slate-200"
                      onClick={() => setPanelOpen(false)}
                      title="Close node explorer"
                      aria-label="Close node explorer"
                    >
                      <X className="h-4 w-4" />
                    </button>
                  </div>
                  <div className="mb-3 flex shrink-0 gap-1 rounded-lg border border-line bg-black/20 p-1">
                    <button
                      type="button"
                      onClick={() => setPanelTab("details")}
                      className={`flex-1 rounded-md px-2 py-1 text-[11px] font-medium transition-colors ${
                        panelTab === "details"
                          ? "bg-blue-500/20 text-blue-200"
                          : "text-slate-500 hover:text-slate-200"
                      }`}
                    >
                      Details
                    </button>
                    <button
                      type="button"
                      onClick={() => setPanelTab("directory")}
                      className={`flex-1 rounded-md px-2 py-1 text-[11px] font-medium transition-colors ${
                        panelTab === "directory"
                          ? "bg-blue-500/20 text-blue-200"
                          : "text-slate-500 hover:text-slate-200"
                      }`}
                    >
                      Directory ({directory.length})
                    </button>
                  </div>
                  <div className="min-h-0 flex-1 overflow-y-auto pr-1">
                    {panelTab === "directory" ? (
                      <div className="space-y-1">
                        {directory.length === 0 ? (
                          <p className="text-[11px] text-slate-500">No visible nodes match the current search/filters.</p>
                        ) : (
                          directory.map((n) => {
                            const meta = styleFor(n.type);
                            const Icon = meta.icon;
                            const active = n.id === selectedId;
                            return (
                              <button
                                key={n.id}
                                type="button"
                                onClick={() => selectNode(n.id, true)}
                                className={`flex w-full items-center gap-2 rounded-lg border px-2 py-1.5 text-left transition-colors ${
                                  active
                                    ? "border-blue-400/70 bg-blue-500/15"
                                    : "border-transparent hover:border-line hover:bg-white/[0.03]"
                                }`}
                              >
                                <span
                                  className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border"
                                  style={{ background: `${meta.border}33`, borderColor: `${meta.border}77`, color: meta.color }}
                                >
                                  <Icon className="h-3 w-3" />
                                </span>
                                <span className="min-w-0 flex-1">
                                  <span className="block truncate text-[11px] font-medium text-slate-200">{n.label}</span>
                                  <span className="block truncate text-[9.5px] text-slate-500">{nodeSubtitle(n)}</span>
                                </span>
                              </button>
                            );
                          })
                        )}
                      </div>
                    ) : selectedNode ? (
                      <div>
                        <div className="mb-2 flex items-center justify-between">
                          <span className="text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                            Selected node
                          </span>
                          <button
                            type="button"
                            className="text-[10px] text-slate-500 hover:text-slate-200"
                            onClick={() => setSelectedId(null)}
                          >
                            Clear
                          </button>
                        </div>
                        <NodeDetails
                          node={selectedNode}
                          graph={graph}
                          scanId={scanId ?? graph.scan_id}
                          visibleIds={visibleIds}
                          onSelect={(id) => selectNode(id, true)}
                        />
                      </div>
                    ) : (
                      <div className="rounded-lg border border-line bg-navy-900/40 p-3">
                        <div className="mb-1 text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                          Graph overview
                        </div>
                        <p className="text-[11px] leading-relaxed text-slate-400">
                          Click any node in the graph or open the Directory tab above to see all stored fields and
                          evidence-backed connections.
                        </p>
                        <div className="mt-2 flex flex-wrap gap-2 text-[10.5px] text-slate-500">
                          <span>{graph.nodes.length} total nodes</span>
                          <span>·</span>
                          <span>{graph.edges.length} edges</span>
                          <span>·</span>
                          <span>{unresolvedTotal} unresolved</span>
                        </div>
                        {relationSummary.length > 0 && (
                          <div className="mt-3 border-t border-line pt-2">
                            <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                              Visible relationships
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {relationSummary.map(({ label, count }) => (
                                <span
                                  key={label}
                                  className="inline-flex items-center gap-1 rounded-full border border-line bg-black/20 px-2 py-0.5 text-[10px] text-slate-400"
                                >
                                  <span className="h-1.5 w-1.5 rounded-full" style={{ background: relationColor(label) }} />
                                  {relationLabel(label)} <span className="font-mono text-slate-500">{count}</span>
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </aside>
              )}
            </div>
          ) : (
            <div className="flex h-[420px] items-center justify-center">
              <Spinner label="Loading graph…" />
            </div>
          )}
        </div>
      )}
      {graph && (
        <p className="mt-2 text-[11px] text-slate-500">
          Graph data exported as JSON via the Export button · scan created {fmtTime(scans.find((s) => s.id === scanId)?.created_at)}
        </p>
      )}
    </>
  );
}
