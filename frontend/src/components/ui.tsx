import type { ReactNode } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Info,
  Loader2,
  MinusCircle,
  XCircle,
} from "lucide-react";

const TONES: Record<string, string> = {
  completed: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  failed: "border-red-500/40 bg-red-500/10 text-red-300",
  running: "border-blue-500/40 bg-blue-500/10 text-blue-300",
  queued: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  pending: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  cancelled: "border-slate-500/40 bg-slate-500/10 text-slate-400",
  skipped: "border-slate-500/30 bg-slate-600/10 text-slate-400",
  confirmed: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  observation: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  informational: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  info: "border-sky-500/30 bg-sky-500/10 text-sky-300",
  low: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  medium: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  high: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  critical: "border-red-500/50 bg-red-500/15 text-red-300",
};

function StatusIcon({ status }: { status: string }) {
  const cls = "h-3.5 w-3.5";
  switch (status) {
    case "running":
      return <Loader2 className={`${cls} animate-spin`} />;
    case "completed":
    case "confirmed":
      return <CheckCircle2 className={cls} />;
    case "failed":
      return <XCircle className={cls} />;
    case "queued":
    case "pending":
      return <Clock className={cls} />;
    case "cancelled":
    case "skipped":
      return <MinusCircle className={cls} />;
    case "observation":
    case "medium":
      return <AlertTriangle className={cls} />;
    default:
      return <Info className={cls} />;
  }
}

export function StatusBadge({ status, label }: { status: string; label?: string }) {
  const tone = TONES[status] ?? "border-slate-500/40 bg-slate-500/10 text-slate-300";
  return (
    <span className={`chip ${tone}`}>
      <StatusIcon status={status} />
      {label ?? status.replace(/_/g, " ")}
    </span>
  );
}

export function StatCard({
  label,
  value,
  icon: Icon,
  hint,
}: {
  label: string;
  value: number | string;
  icon: React.ComponentType<{ className?: string }>;
  hint?: string;
}) {
  return (
    <div className="card p-4">
      <div className="flex items-center justify-between gap-3">
        <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-400">{label}</div>
        <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-blue-500/25 bg-blue-500/10 text-blue-300">
          <Icon className="h-4 w-4" />
        </div>
      </div>
      <div className="mt-2 text-2xl font-semibold tabular-nums text-slate-100">{value}</div>
      {hint ? <div className="mt-1 text-[11px] text-slate-500">{hint}</div> : null}
    </div>
  );
}

export function PageHeader({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-100">{title}</h1>
        {subtitle ? <p className="mt-1 max-w-2xl text-[13px] text-slate-400">{subtitle}</p> : null}
      </div>
      {children ? <div className="flex flex-wrap items-center gap-2">{children}</div> : null}
    </div>
  );
}

export function EmptyState({
  icon: Icon,
  title,
  children,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="card flex flex-col items-center justify-center px-6 py-12 text-center">
      <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl border border-blue-500/25 bg-blue-500/10 text-blue-300">
        <Icon className="h-6 w-6" />
      </div>
      <div className="text-sm font-semibold text-slate-200">{title}</div>
      {children ? <div className="mt-1 max-w-md text-[13px] text-slate-400">{children}</div> : null}
    </div>
  );
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <div className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-[13px] text-red-200">
      <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
      <span>{message}</span>
    </div>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 py-6 text-[13px] text-slate-400">
      <Loader2 className="h-4 w-4 animate-spin" />
      {label ?? "Loading…"}
    </div>
  );
}

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function fmtDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "—";
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const m = Math.floor(ms / 60_000);
  const s = Math.round((ms % 60_000) / 1000);
  return `${m}m ${s}s`;
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}
