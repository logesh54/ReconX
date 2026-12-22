import { useState } from "react";
import { KeyRound } from "lucide-react";
import { useAuth } from "../AuthContext";
import { useWorkspace } from "../WorkspaceContext";
import { ErrorBox, PageHeader } from "../components/ui";

export default function AccountPage() {
  const { user, changePassword } = useAuth();
  const { roleLabel, client, project } = useWorkspace();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (next !== confirm) {
      setError("New passwords do not match.");
      return;
    }
    setSubmitting(true);
    try {
      await changePassword(current, next);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setSubmitting(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Account"
        subtitle="Your profile and password. Changing the password revokes every active session for this user."
      />
      <div className="grid gap-4 xl:grid-cols-2">
        <section className="card p-5">
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Profile</h2>
          <dl className="grid grid-cols-[130px_1fr] gap-y-2 text-[13px]">
            <dt className="text-slate-500">Username</dt>
            <dd className="font-mono text-slate-200">{user?.username}</dd>
            <dt className="text-slate-500">Display name</dt>
            <dd className="text-slate-200">{user?.display_name || "—"}</dd>
            <dt className="text-slate-500">Workspace role</dt>
            <dd className="text-slate-200">{roleLabel}</dd>
            <dt className="text-slate-500">Active client</dt>
            <dd className="text-slate-200">{client.client_name}</dd>
            <dt className="text-slate-500">Active project</dt>
            <dd className="text-slate-200">{project.project_name}</dd>
          </dl>
        </section>

        <section className="card p-5">
          <div className="mb-3 flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-blue-300" />
            <h2 className="text-sm font-semibold text-slate-200">Change password</h2>
          </div>
          {error && <div className="mb-3"><ErrorBox message={error} /></div>}
          <form className="space-y-3" onSubmit={(e) => void submit(e)}>
            <div>
              <label className="label" htmlFor="current-password">Current password</label>
              <input
                id="current-password"
                className="input"
                type="password"
                autoComplete="current-password"
                value={current}
                onChange={(e) => setCurrent(e.target.value)}
                disabled={submitting}
                required
              />
            </div>
            <div>
              <label className="label" htmlFor="new-password">New password</label>
              <input
                id="new-password"
                className="input"
                type="password"
                autoComplete="new-password"
                value={next}
                onChange={(e) => setNext(e.target.value)}
                disabled={submitting}
                required
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Minimum 12 characters with uppercase, lowercase, a digit and a symbol; must not contain your username.
              </p>
            </div>
            <div>
              <label className="label" htmlFor="confirm-password">Confirm new password</label>
              <input
                id="confirm-password"
                className="input"
                type="password"
                autoComplete="new-password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                disabled={submitting}
                required
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "Updating…" : "Change password"}
            </button>
          </form>
        </section>
      </div>
    </>
  );
}
