import { Link } from "react-router-dom";
import { PlusCircle, Radar } from "lucide-react";
import { PageHeader } from "./../components/ui";

export default function IntelPage({
  title,
  description,
  phase,
}: {
  title: string;
  description: string;
  phase: number;
}) {
  return (
    <>
      <PageHeader title={title} subtitle={description} />
      <div className="card flex flex-col items-center justify-center px-6 py-14 text-center">
        <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-blue-500/25 bg-blue-500/10 text-blue-300">
          <Radar className="h-7 w-7" />
        </div>
        <div className="text-base font-semibold text-slate-100">No {title.toLowerCase()} data yet</div>
        <p className="mt-2 max-w-lg text-[13px] leading-relaxed text-slate-400">
          This view is wired into the dashboard navigation, but its reconnaissance module is not part
          of the current build. It is scheduled for <span className="font-semibold text-slate-200">Phase {phase}</span>{" "}
          of the ReconX roadmap. Results collected by modules will appear here automatically once enabled.
        </p>
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
          <Link to="/scan/new" className="btn btn-primary">
            <PlusCircle className="h-4 w-4" /> New Reconnaissance
          </Link>
          <Link to="/scans" className="btn">Scan History</Link>
        </div>
      </div>
    </>
  );
}
