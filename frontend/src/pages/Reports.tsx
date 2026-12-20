import { useEffect, useState } from "react";
import { Download, FileText, FolderOpen } from "lucide-react";
import { api } from "../api";
import type { ReportGroup } from "../types";
import { EmptyState, ErrorBox, PageHeader, Spinner, fmtBytes, fmtTime } from "../components/ui";

export default function Reports() {
  const [items, setItems] = useState<ReportGroup[]>([]);
  const [dir, setDir] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .reports()
      .then((res) => {
        setItems(res.items);
        setDir(res.reports_dir);
      })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)))
      .finally(() => setLoading(false));
  }, []);

  return (
    <>
      <PageHeader
        title="Reports"
        subtitle="Per-scan report bundles: PDF, HTML, JSON, CSV and XLSX with an evidence folder."
      />
      {error && <div className="mb-4"><ErrorBox message={error} /></div>}
      {loading ? (
        <Spinner />
      ) : items.length === 0 ? (
        <div className="space-y-4">
          <EmptyState icon={FileText} title="No reports generated yet">
            Report generation is scheduled for Phase 7. Each report directory will contain
            report.pdf, report.html, results.json, CSV/XLSX exports and an evidence/ folder.
          </EmptyState>
          {dir && (
            <div className="card flex items-center gap-2 px-4 py-3 text-[12px] text-slate-400">
              <FolderOpen className="h-4 w-4 text-slate-500" /> Report storage:{" "}
              <span className="font-mono text-slate-300">{dir}</span>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((g) => (
            <div key={`${g.target}-${g.scan}`} className="card">
              <div className="flex items-center justify-between border-b border-line px-5 py-3">
                <div>
                  <span className="text-sm font-semibold text-slate-100">{g.target}</span>
                  <span className="ml-2 text-[12px] text-slate-500">{g.scan}</span>
                </div>
                <FileText className="h-4 w-4 text-slate-500" />
              </div>
              <table className="table-base">
                <tbody>
                  {g.files.map((f) => (
                    <tr key={f.rel_path}>
                      <td className="font-mono text-[12px] text-slate-300">{f.rel_path}</td>
                      <td className="text-right text-[12px] text-slate-400">{fmtBytes(f.size_bytes)}</td>
                      <td className="text-right text-[12px] text-slate-400">{fmtTime(f.modified_at)}</td>
                      <td className="text-right">
                        <a
                          className="btn"
                          href={`/api/reports/file?path=${encodeURIComponent(f.rel_path)}`}
                          download={f.name}
                        >
                          <Download className="h-3.5 w-3.5" /> Download
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
