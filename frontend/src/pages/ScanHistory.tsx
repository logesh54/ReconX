import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { History, PlusCircle, RefreshCw } from "lucide-react";
import { api } from "../api";
import type { Scan } from "../types";
import { EmptyState, ErrorBox, PageHeader, Spinner, StatusBadge, fmtDuration, fmtTime } from "../components/ui";

const STATUS_FILTERS = ["all", "queued", "running", "completed", "failed", "cancelled"] as const;

export default function ScanHistory() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<string>("all");
  const [query, setQuery] = useState("");

  const load = async (silent = false) => {
    try {
      const data = await api.scans(100);
      setScans(data.items);
      setError(null);
    } catch (e) {
      if (!silent) setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const anyActive = scans.some((s) => s.status === "queued" || s.status === "running");
  useEffect(() => {
    if (!anyActive) return;
    const id = setInterval(() => void load(true), 3000);
    return () => clearInterval(id);
  }, [anyActive]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return scans.filter((s) => {
      if (filter !== "all" && s.status !== filter) return false;
      if (q && !s.target.includes(q) && !s.profile.includes(q)) return false;
      return true;
    });
  }, [scans, filter, query]);

  return (
    <>
      <PageHeader title="Scan History" subtitle="Every scan is stored with its module results, evidence and timestamps.">
        <button type="button" className="btn" onClick={() => void load()}>
          <RefreshCw className="h-4 w-4" /> Refresh
        </button>
        <Link to="/scan/new" className="btn btn-primary">
          <PlusCircle className="h-4 w-4" /> New Reconnaissance
        </Link>
      </PageHeader>

      {error && <div className="mb-4"><ErrorBox message={error} /></div>}

      <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
        <input
          className="input max-w-xs"
          placeholder="Filter by target or profile…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <div className="flex flex-wrap gap-1.5">
          {STATUS_FILTERS.map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => setFilter(s)}
              className={`chip cursor-pointer ${
                filter === s
                  ? "border-blue-500 bg-blue-500/15 text-blue-200"
                  : "border-line bg-navy-900/50 text-slate-400 hover:text-slate-200"
              }`}
            >
              {s}
            </button>
          ))}
        </div>
        <span className="ml-auto text-[12px] text-slate-500">
          {filtered.length} of {scans.length} scan{scans.length === 1 ? "" : "s"}
        </span>
      </div>

      {loading ? (
        <Spinner />
      ) : filtered.length === 0 ? (
        <EmptyState icon={History} title={scans.length === 0 ? "No scans yet" : "No scans match the filter"}>
          {scans.length === 0 ? (
            <>
              Run passive reconnaissance on a domain or IP you are authorized to assess.
              <div className="mt-4">
                <Link to="/scan/new" className="btn btn-primary">
                  <PlusCircle className="h-4 w-4" /> New Reconnaissance
                </Link>
              </div>
            </>
          ) : (
            "Adjust the status filter or search query."
          )}
        </EmptyState>
      ) : (
        <div className="card overflow-x-auto">
          <table className="table-base">
            <thead>
              <tr>
                <th>ID</th>
                <th>Target</th>
                <th>Profile</th>
                <th>Mode</th>
                <th>Status</th>
                <th>Modules</th>
                <th>Duration</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {filtered.map((s) => (
                <tr key={s.id}>
                  <td className="font-mono text-slate-400">#{s.id}</td>
                  <td>
                    <div className="font-medium text-slate-100">{s.target}</div>
                    <div className="text-[11px] text-slate-500">{s.target_kind}</div>
                  </td>
                  <td className="text-slate-300">{s.profile}</td>
                  <td>
                    <span className={s.mode === "active" ? "text-amber-300" : "text-slate-400"}>{s.mode}</span>
                  </td>
                  <td><StatusBadge status={s.status} /></td>
                  <td>
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-navy-700">
                        <div
                          className={`h-full rounded-full ${s.status === "failed" ? "bg-red-500" : "bg-blue-500"}`}
                          style={{ width: `${s.progress.percent}%` }}
                        />
                      </div>
                      <span className="text-[11px] tabular-nums text-slate-400">
                        {s.progress.done}/{s.progress.total}
                      </span>
                    </div>
                  </td>
                  <td className="whitespace-nowrap text-slate-400">{fmtDuration(s.duration_ms)}</td>
                  <td className="whitespace-nowrap text-slate-400">{fmtTime(s.created_at)}</td>
                  <td>
                    <Link to={`/scans/${s.id}`} className="text-[12px] text-blue-300 hover:text-blue-200">
                      Details
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
