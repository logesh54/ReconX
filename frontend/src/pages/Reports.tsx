import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Archive,
  Download,
  FileText,
  PlusCircle,
  RefreshCw,
  Upload,
} from "lucide-react";
import { api } from "../api";
import { useWorkspace } from "../WorkspaceContext";
import type {
  ExportItem,
  ImportResult,
  ReportGenerateResult,
  ReportGroup,
  Scan,
} from "../types";
import { EmptyState, ErrorBox, PageHeader, Spinner, fmtBytes, fmtTime } from "../components/ui";

const FORMATS: { key: string; label: string }[] = [
  { key: "html", label: "HTML" },
  { key: "pdf", label: "PDF" },
  { key: "json", label: "JSON" },
  { key: "csv", label: "CSV" },
  { key: "xlsx", label: "XLSX" },
];

export default function Reports() {
  const { canWrite, canAdmin, workspaceKey } = useWorkspace();
  const [items, setItems] = useState<ReportGroup[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [scanId, setScanId] = useState<string>("");
  const [selected, setSelected] = useState<string[]>(FORMATS.map((f) => f.key));
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [generating, setGenerating] = useState(false);
  const [genError, setGenError] = useState<string | null>(null);
  const [result, setResult] = useState<ReportGenerateResult | null>(null);

  const [exports, setExports] = useState<ExportItem[]>([]);
  const [exporting, setExporting] = useState(false);
  const [transferError, setTransferError] = useState<string | null>(null);
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importing, setImporting] = useState(false);
  const [importResult, setImportResult] = useState<ImportResult | null>(null);

  const loadReports = useCallback(async () => {
    const res = await api.reports();
    setItems(res.items);
  }, []);

  const loadExports = useCallback(async () => {
    const res = await api.exports();
    setExports(res.items);
  }, []);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [rep, scanList, exp] = await Promise.all([
        api.reports(),
        api.scans(50),
        api.exports(),
      ]);
      setItems(rep.items);
      const done = scanList.items.filter((s) => s.status === "completed");
      setScans(done);
      setScanId((cur) => (cur && done.some((s) => String(s.id) === cur) ? cur : done[0] ? String(done[0].id) : ""));
      setExports(exp.items);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // Workspace switch remounts this component and this effect refetches all tenant data.
    setLoading(true);
    setResult(null);
    setImportResult(null);
    void loadAll();
  }, [loadAll, workspaceKey]);

  const chosenScan = useMemo(() => scans.find((s) => String(s.id) === scanId) ?? null, [scans, scanId]);

  const toggleFormat = (key: string) => {
    setSelected((prev) => (prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]));
  };

  const generate = async () => {
    if (!canWrite || !scanId || selected.length === 0) return;
    setGenerating(true);
    setGenError(null);
    setResult(null);
    try {
      const res = await api.generateReport(Number(scanId), selected);
      setResult(res);
      await loadReports();
    } catch (e) {
      setGenError(e instanceof Error ? e.message : String(e));
    } finally {
      setGenerating(false);
    }
  };

  const createExport = async () => {
    setExporting(true);
    setTransferError(null);
    try {
      await api.createExport();
      await loadExports();
    } catch (e) {
      setTransferError(e instanceof Error ? e.message : String(e));
    } finally {
      setExporting(false);
    }
  };

  const doImport = async () => {
    if (!canAdmin || !importFile) return;
    setImporting(true);
    setTransferError(null);
    setImportResult(null);
    try {
      const res = await api.importBundle(importFile);
      setImportResult(res);
      setImportFile(null);
      await loadAll();
    } catch (e) {
      setTransferError(e instanceof Error ? e.message : String(e));
    } finally {
      setImporting(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Reports"
        subtitle="Per-scan report bundles and project export/import. Downloads are authorized by database report/export IDs."
      >
        <button type="button" className="btn" onClick={() => void loadAll()}>
          <RefreshCw className="h-4 w-4" /> Refresh
        </button>
      </PageHeader>
      {error && <div className="mb-4"><ErrorBox message={error} /></div>}

      {canWrite && (
        <div className="card mb-4 p-5">
          <div className="flex flex-wrap items-end gap-4">
            <div className="min-w-[260px] flex-1">
              <label className="mb-1 block text-[11px] uppercase tracking-wide text-slate-500">Completed scan</label>
              <select className="input" value={scanId} onChange={(e) => setScanId(e.target.value)} disabled={scans.length === 0}>
                {scans.length === 0 && <option value="">No completed scans yet</option>}
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    #{s.id} · {s.target} · {s.profile} · {s.mode}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <div className="mb-1 text-[11px] uppercase tracking-wide text-slate-500">Formats</div>
              <div className="flex flex-wrap gap-1.5">
                {FORMATS.map((f) => (
                  <label
                    key={f.key}
                    className={`chip cursor-pointer border ${
                      selected.includes(f.key)
                        ? "border-blue-500/50 bg-blue-500/15 text-blue-200"
                        : "border-line bg-navy-900/60 text-slate-400"
                    }`}
                  >
                    <input
                      type="checkbox"
                      className="mr-1 accent-blue-500"
                      checked={selected.includes(f.key)}
                      onChange={() => toggleFormat(f.key)}
                    />
                    {f.label}
                  </label>
                ))}
              </div>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void generate()}
              disabled={generating || !scanId || selected.length === 0}
            >
              <FileText className="h-4 w-4" />
              {generating ? "Generating…" : "Generate report"}
            </button>
          </div>
          {chosenScan && (
            <p className="mt-2 text-[11px] text-slate-500">
              Report for scan #{chosenScan.id} ({chosenScan.target}). Regenerating replaces the files for that scan.
            </p>
          )}
          {genError && <div className="mt-3"><ErrorBox message={genError} /></div>}
          {result && (
            <div className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-4">
              <div className="flex flex-wrap items-center gap-2 text-[12px] text-emerald-200">
                <span className="font-semibold">Report generated</span>
                <span className="font-mono text-emerald-300/90">{result.directory}</span>
                <span className="text-slate-400">· {result.files.length} file{result.files.length === 1 ? "" : "s"}</span>
                <span className={`chip border ${result.pdf_generated ? "border-emerald-500/40 text-emerald-300" : "border-amber-500/40 text-amber-300"}`}>
                  {result.pdf_generated ? "PDF ok" : "PDF not generated"}
                </span>
              </div>
              {result.warnings.length > 0 && (
                <ul className="mt-2 list-disc pl-5 text-[11px] text-amber-300">
                  {result.warnings.map((w, i) => <li key={i}>{w}</li>)}
                </ul>
              )}
              <div className="mt-3 grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
                {result.files.map((f) => (
                  <a
                    key={f.report_id}
                    className="flex items-center justify-between gap-2 rounded border border-line bg-navy-900/60 px-2.5 py-1.5 text-[11px] text-slate-300 hover:border-blue-500/40"
                    href={f.download_url}
                    download={f.name}
                  >
                    <span className="truncate font-mono">{f.rel_path.replace(`${result.directory}/`, "")}</span>
                    <span className="flex shrink-0 items-center gap-2 text-slate-500">
                      {fmtBytes(f.size_bytes)} <Download className="h-3.5 w-3.5" />
                    </span>
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {loading ? (
        <Spinner />
      ) : items.length === 0 ? (
        <EmptyState icon={FileText} title="No reports generated yet">
          {canWrite
            ? "Choose a completed scan above and press Generate report. Each bundle contains report.html, report.pdf, results.json, report.xlsx, per-category CSV files, an evidence/ folder and a SHA-256 manifest.json."
            : "No reports are available in this workspace."}
          {canWrite && scans.length === 0 && (
            <div className="mt-4">
              <a className="btn btn-primary" href="/scan/new">
                <PlusCircle className="h-4 w-4" /> New Reconnaissance
              </a>
            </div>
          )}
        </EmptyState>
      ) : (
        <div className="space-y-4">
          {items.map((g) => (
            <div key={`${g.target}-${g.scan_id}`} className="card">
              <div className="flex items-center justify-between border-b border-line px-5 py-3">
                <div>
                  <span className="text-sm font-semibold text-slate-100">{g.target}</span>
                  <span className="ml-2 text-[12px] text-slate-500">scan #{g.scan_id}</span>
                </div>
                <FileText className="h-4 w-4 text-slate-500" />
              </div>
              <div className="overflow-x-auto">
                <table className="table-base">
                  <tbody>
                    {g.files.map((f) => (
                      <tr key={f.id}>
                        <td className="font-mono text-[12px] text-slate-300">{f.rel_path}</td>
                        <td className="text-right text-[12px] text-slate-400">{fmtBytes(f.size_bytes)}</td>
                        <td className="text-right text-[12px] text-slate-400">{fmtTime(f.generated_at)}</td>
                        <td className="text-right">
                          <a className="btn" href={f.download_url} download={f.name}>
                            <Download className="h-3.5 w-3.5" /> Download
                          </a>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="mt-6 grid gap-4 xl:grid-cols-2">
        <section className="card p-5">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Archive className="h-4 w-4 text-blue-300" />
              <h2 className="text-sm font-semibold text-slate-200">Project export</h2>
            </div>
            {canWrite && (
              <button type="button" className="btn btn-primary" onClick={() => void createExport()} disabled={exporting}>
                {exporting ? "Building…" : "Export project"}
              </button>
            )}
          </div>
          <p className="mb-3 text-[12px] leading-relaxed text-slate-500">
            Creates a signed-manifest ZIP bundle for this project. Exported client data is confidential: store it
            encrypted and transfer it only over trusted channels.
          </p>
          {!canWrite && (
            <p className="text-[12px] text-slate-500">Your role cannot create exports.</p>
          )}
          {exports.length === 0 ? (
            <p className="text-[13px] text-slate-500">No exports created in this workspace.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="table-base table-compact">
                <thead>
                  <tr><th>File</th><th>Size</th><th>Created</th><th /></tr>
                </thead>
                <tbody>
                  {exports.map((e) => (
                    <tr key={e.id}>
                      <td className="font-mono text-[11px]">{e.filename}</td>
                      <td>{fmtBytes(e.size_bytes)}</td>
                      <td>{fmtTime(e.created_at)}</td>
                      <td className="text-right">
                        <a className="btn px-2 py-1 text-[11px]" href={e.download_url} download={e.filename}>
                          <Download className="h-3.5 w-3.5" /> Download
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="card p-5">
          <div className="mb-3 flex items-center gap-2">
            <Upload className="h-4 w-4 text-blue-300" />
            <h2 className="text-sm font-semibold text-slate-200">Project import</h2>
          </div>
          {!canAdmin ? (
            <p className="text-[12px] text-slate-500">Only Super Admins and Client Admins can import bundles.</p>
          ) : (
            <>
              <p className="mb-3 text-[12px] leading-relaxed text-slate-500">
                Import allocates new internal IDs and never overwrites existing records. ZIP contents, manifest hashes
                and schema versions are verified server-side before any database write.
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="file"
                  accept=".zip,application/zip"
                  className="input max-w-xs"
                  onChange={(e) => setImportFile(e.target.files?.[0] ?? null)}
                  disabled={importing}
                />
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!importFile || importing}
                  onClick={() => void doImport()}
                >
                  {importing ? "Importing…" : "Import bundle"}
                </button>
              </div>
            </>
          )}
          {transferError && <div className="mt-3"><ErrorBox message={transferError} /></div>}
          {importResult && (
            <div className="mt-3 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3 text-[12px] text-emerald-200">
              Imported scans: {importResult.scan_ids.map((id) => `#${id}`).join(", ") || "none"} · rows:{" "}
              {importResult.rows} · original IDs: {importResult.original_scan_ids.map((id) => `#${id}`).join(", ") || "—"}
            </div>
          )}
        </section>
      </div>
    </>
  );
}
