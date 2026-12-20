import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Controls, Background, MiniMap, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Download, Share2 } from "lucide-react";
import { api } from "../api";
import type { Scan, ScanGraph } from "../types";
import { EmptyState, ErrorBox, PageHeader, Spinner, fmtTime } from "../components/ui";

function layout(graph: ScanGraph): { nodes: Node[]; edges: Edge[] } {
  const others = graph.nodes.filter((n) => n.type !== "target");
  const radius = Math.max(170, Math.min(420, 70 + others.length * 14));
  const pos = new Map<string, { x: number; y: number }>();
  graph.nodes.forEach((n) => {
    if (n.type === "target") {
      pos.set(n.id, { x: 0, y: 0 });
    }
  });
  others.forEach((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(1, others.length) - Math.PI / 2;
    const ring = n.type === "ip" ? radius * 0.62 : radius;
    pos.set(n.id, { x: Math.cos(angle) * ring, y: Math.sin(angle) * ring });
  });

  const nodes: Node[] = graph.nodes.map((n) => ({
    id: n.id,
    position: pos.get(n.id) ?? { x: 0, y: 0 },
    data: { label: n.label },
    style: {
      background: n.type === "target" ? "#1d4ed8" : "#0d1628",
      color: "#e2e8f5",
      border: `1px solid ${n.type === "target" ? "#60a5fa" : n.type === "ip" ? "#0e7490" : "#2c4270"}`,
      borderRadius: 10,
      fontSize: 11,
      fontWeight: 600,
      padding: "8px 10px",
      width: 190,
      textAlign: "center" as const,
    },
  }));
  const edges: Edge[] = graph.edges.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.label,
    style: { stroke: "#3b82f6", strokeWidth: 1.2 },
    labelStyle: { fill: "#93c5fd", fontSize: 10 },
  }));
  return { nodes, edges };
}

export default function GraphPage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [scanId, setScanId] = useState<number | null>(null);
  const [graph, setGraph] = useState<ScanGraph | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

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
    api
      .scanGraph(scanId)
      .then(setGraph)
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
  }, [scanId]);

  const { nodes, edges } = useMemo(
    () => (graph ? layout(graph) : { nodes: [] as Node[], edges: [] as Edge[] }),
    [graph],
  );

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

  return (
    <>
      <PageHeader
        title="Infrastructure Graph"
        subtitle="Relationships are derived only from collected evidence — no assumed ownership."
      >
        {scans.length > 0 && (
          <select
            className="input max-w-xs"
            value={scanId ?? ""}
            onChange={(e) => setScanId(Number(e.target.value))}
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
        <EmptyState icon={Share2} title="No scan data to graph yet">
          Run a scan first; the graph is built from stored evidence (target → subdomains → IPs → ASN).
          <div className="mt-4">
            <Link to="/scan/new" className="btn btn-primary">New Reconnaissance</Link>
          </div>
        </EmptyState>
      ) : (
        <div className="card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-3 text-[12px] text-slate-400">
            <span>
              Scan #{scanId} · {graph ? `${graph.nodes.length} node${graph.nodes.length === 1 ? "" : "s"}, ${graph.edges.length} edge${graph.edges.length === 1 ? "" : "s"}` : "loading…"}
            </span>
            {graph && <span className="text-[11px] text-slate-500">{graph.note}</span>}
          </div>
          <div className="h-[600px] w-full bg-[#070c17]">
            {graph ? (
              <ReactFlow
                nodes={nodes}
                edges={edges}
                fitView
                nodesConnectable={false}
                proOptions={{ hideAttribution: true }}
              >
                <Background gap={22} size={1} color="#16223a" />
                <Controls />
                <MiniMap pannable zoomable nodeColor="#2563eb" maskColor="rgba(5,8,16,0.7)" />
              </ReactFlow>
            ) : (
              <Spinner label="Loading graph…" />
            )}
          </div>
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
