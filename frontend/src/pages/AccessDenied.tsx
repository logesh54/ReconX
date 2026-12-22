import { ShieldAlert } from "lucide-react";
import { useAuth } from "../AuthContext";

export default function AccessDenied({
  title = "Access denied",
  message = "Your role does not permit access to this page.",
}: {
  title?: string;
  message?: string;
}) {
  const { user } = useAuth();
  return (
    <div className="flex min-h-screen items-center justify-center bg-navy-950 px-4">
      <div className="card max-w-md p-6 text-center">
        <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-xl border border-amber-500/30 bg-amber-500/10 text-amber-300">
          <ShieldAlert className="h-6 w-6" />
        </div>
        <h1 className="text-base font-semibold text-slate-100">{title}</h1>
        <p className="mt-2 text-[13px] leading-relaxed text-slate-400">{message}</p>
        {user && <p className="mt-2 text-[11px] text-slate-500">Active user: {user.username}</p>}
      </div>
    </div>
  );
}
