import { Link } from "react-router-dom";
import { Compass } from "lucide-react";
import { PageHeader } from "../components/ui";

export default function NotFound() {
  return (
    <>
      <PageHeader title="Page not found" />
      <div className="card flex flex-col items-center justify-center px-6 py-14 text-center">
        <Compass className="mb-3 h-8 w-8 text-slate-500" />
        <div className="text-sm font-semibold text-slate-200">This page does not exist.</div>
        <p className="mt-1 text-[13px] text-slate-400">Check the address or return to the dashboard.</p>
        <Link to="/" className="btn btn-primary mt-5">Go to Dashboard</Link>
      </div>
    </>
  );
}
