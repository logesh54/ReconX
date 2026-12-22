import { useEffect, useState } from "react";
import { Lock, LogIn, Radar } from "lucide-react";
import { api, ApiError } from "../api";
import { useAuth } from "../AuthContext";

export default function LoginPage() {
  const { login, sessionMessage } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [needsSetup, setNeedsSetup] = useState(false);

  useEffect(() => {
    let stop = false;
    api
      .authStatus()
      .then((st) => {
        if (!stop) setNeedsSetup(st.needs_setup);
      })
      .catch(() => undefined);
    return () => {
      stop = true;
    };
  }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      setError("Enter your username and password.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await login(username.trim(), password);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429) setError(err.message);
        else setError("Invalid username or password.");
      } else {
        setError("Sign in failed. Try again.");
      }
      setPassword("");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-navy-950 px-4 py-10">
      <div className="w-full max-w-md">
        <div className="mb-6 flex items-center gap-3">
          <span className="flex h-11 w-11 items-center justify-center rounded-xl border border-blue-500/30 bg-blue-500/15 text-blue-300">
            <Radar className="h-6 w-6" />
          </span>
          <div>
            <div className="text-lg font-bold tracking-wide text-slate-100">
              Recon<span className="text-blue-400">X</span>
            </div>
            <div className="text-[11px] uppercase tracking-[0.16em] text-slate-500">
              Domain &amp; IP Intelligence
            </div>
          </div>
        </div>

        <form className="card p-6" onSubmit={(e) => void submit(e)}>
          <div className="mb-5 flex items-center gap-2">
            <Lock className="h-4 w-4 text-blue-300" />
            <h1 className="text-base font-semibold text-slate-100">Sign in</h1>
          </div>

          {sessionMessage && (
            <div className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[13px] text-amber-200">
              {sessionMessage}
            </div>
          )}
          {needsSetup && (
            <div className="mb-4 rounded-lg border border-blue-500/40 bg-blue-500/10 px-3 py-2 text-[12px] leading-relaxed text-blue-200">
              No Super Admin exists yet. On the ReconX host run:
              <div className="mt-1 font-mono text-[11px] text-blue-100">
                reconx auth init --username &lt;admin&gt;
              </div>
            </div>
          )}
          {error && (
            <div className="mb-4 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-[13px] text-red-200">
              {error}
            </div>
          )}

          <label className="label" htmlFor="username">
            Username
          </label>
          <input
            id="username"
            className="input mb-4"
            autoComplete="username"
            autoFocus
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            disabled={submitting}
          />

          <label className="label" htmlFor="login-password">
            Password
          </label>
          <input
            id="login-password"
            className="input mb-5"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            disabled={submitting}
          />

          <button type="submit" className="btn btn-primary w-full justify-center" disabled={submitting}>
            <LogIn className="h-4 w-4" />
            {submitting ? "Signing in…" : "Sign in"}
          </button>
          <p className="mt-4 text-[11px] leading-relaxed text-slate-500">
            Sessions are server-side, stored in an HttpOnly cookie. Accounts are created by an administrator;
            there is no public registration.
          </p>
        </form>
      </div>
    </div>
  );
}
