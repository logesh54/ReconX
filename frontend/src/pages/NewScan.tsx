import { useEffect, useMemo, useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import {
  AlertTriangle,
  ArrowLeft,
  ChevronDown,
  Globe,
  Layers,
  Radar,
  Server,
  Shield,
  Sliders,
  X,
  Zap,
} from "lucide-react";
import { api } from "../api";
import type { Meta, Profile } from "../types";
import { ErrorBox, PageHeader, Spinner } from "../components/ui";

const PROFILE_ICONS: Record<string, React.ComponentType<{ className?: string }>> = {
  zap: Zap,
  layers: Layers,
  globe: Globe,
  server: Server,
  network: Radar,
  sliders: Sliders,
  scan: Shield,
};

function detectTarget(raw: string): { kind: "domain" | "ipv4" | "ipv6" | "invalid" | "empty"; hint: string } {
  const s = raw.trim().toLowerCase();
  if (!s) return { kind: "empty", hint: "" };
  if (s.includes("://") || s.includes("/") || s.includes("@") || s.includes("?")) {
    return { kind: "invalid", hint: "Enter a bare hostname or IP (no scheme, path or port)." };
  }
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) {
    const ok = s.split(".").every((o) => Number(o) >= 0 && Number(o) <= 255);
    return ok ? { kind: "ipv4", hint: "IPv4 address" } : { kind: "invalid", hint: "IPv4 octets must be 0–255." };
  }
  if (s.includes(":")) return { kind: "ipv6", hint: "IPv6 address" };
  if (/^[a-z0-9.-]+$/.test(s) && s.includes(".") && !s.startsWith(".") && !s.endsWith(".")) {
    return { kind: "domain", hint: "Domain name" };
  }
  return { kind: "invalid", hint: "Expected a domain (example.com), IPv4 or IPv6 address." };
}

export default function NewScan() {
  const navigate = useNavigate();
  const [meta, setMeta] = useState<Meta | null>(null);
  const [metaError, setMetaError] = useState<string | null>(null);

  const [target, setTarget] = useState("");
  const [profile, setProfile] = useState("quick_recon");
  const [mode, setMode] = useState<"passive" | "active">("passive");
  const [authorized, setAuthorized] = useState(false);
  const [note, setNote] = useState("");
  const [label, setLabel] = useState("");
  const [customModules, setCustomModules] = useState<string[]>([]);
  const [confirming, setConfirming] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.meta().then(setMeta).catch((e) => setMetaError(e instanceof Error ? e.message : String(e)));
  }, []);

  const detected = useMemo(() => detectTarget(target), [target]);
  const selected: Profile | undefined = meta?.profiles.find((p) => p.id === profile);
  const isCustom = profile === "custom";
  const moduleTitle = (name: string) => meta?.modules.find((m) => m.name === name)?.title ?? name;

  const chooseProfile = (p: Profile) => {
    setProfile(p.id);
    setMode(p.default_mode);
    setAuthorized(false);
    if (p.id !== "custom") setCustomModules([]);
    setError(null);
  };

  const toggleCustomModule = (name: string) => {
    setCustomModules((cur) => (cur.includes(name) ? cur.filter((m) => m !== name) : [...cur, name]));
  };

  const submit = () => {
    setError(null);
    if (detected.kind === "empty") {
      setError("Enter a target: domain name, IPv4 or IPv6 address.");
      return;
    }
    if (detected.kind === "invalid") {
      setError(detected.hint);
      return;
    }
    if (mode === "active" && !authorized) {
      setError("Active reconnaissance requires confirming that you are authorized to test this target.");
      return;
    }
    if (mode === "active") {
      setConfirming(true);
      return;
    }
    void doSubmit();
  };

  const doSubmit = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const scan = await api.createScan({
        target: target.trim(),
        profile,
        mode,
        authorized,
        scope_note: note.trim() || undefined,
        label: label.trim() || undefined,
        modules: isCustom && customModules.length ? customModules : undefined,
        requested_by: "web",
      });
      navigate(`/scans/${scan.id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setConfirming(false);
      setSubmitting(false);
    }
  };

  if (metaError) {
    return (
      <>
        <PageHeader title="New Reconnaissance" />
        <ErrorBox message={`Could not load capabilities: ${metaError}`} />
      </>
    );
  }
  if (!meta) return <Spinner label="Loading capability registry…" />;

  return (
    <>
      <PageHeader
        title="New Reconnaissance"
        subtitle="Pick a target, choose a scan profile. Passive is the default; active modules require explicit authorization."
      >
        <Link to="/" className="btn">
          <ArrowLeft className="h-4 w-4" /> Back
        </Link>
      </PageHeader>

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          {/* Target */}
          <div className="card p-5">
            <label htmlFor="target" className="label">Target</label>
            <div className="flex flex-wrap items-center gap-3">
              <input
                id="target"
                className="input flex-1 font-mono"
                placeholder="example.com · 192.0.2.10 · 2001:db8::1"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") submit();
                }}
                autoComplete="off"
                spellCheck={false}
                autoFocus
              />
              <span
                className={`chip whitespace-nowrap ${
                  detected.kind === "invalid"
                    ? "border-red-500/40 bg-red-500/10 text-red-300"
                    : detected.kind === "empty"
                      ? "border-slate-600/50 bg-slate-600/10 text-slate-400"
                      : "border-blue-500/40 bg-blue-500/10 text-blue-300"
                }`}
              >
                {detected.kind === "empty"
                  ? "awaiting input"
                  : detected.kind === "invalid"
                    ? "invalid format"
                    : `${detected.kind} · ${detected.hint}`}
              </span>
            </div>
            <p className="mt-2 text-[11px] text-slate-500">
              Public targets are allowed by default. Private, loopback and link-local addresses must be
              explicitly allowlisted in{" "}
              <Link to="/settings" className="text-blue-300 hover:text-blue-200">Settings → Allowed targets</Link>.
            </p>
          </div>

          {/* Profiles */}
          <div className="card p-5">
            <div className="label">Scan profile</div>
            <div className="grid gap-3 md:grid-cols-2">
              {meta.profiles.map((p) => {
                const Icon = PROFILE_ICONS[p.icon] ?? Shield;
                const active = p.id === profile;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => chooseProfile(p)}
                    className={`rounded-xl border p-4 text-left transition-colors ${
                      active
                        ? "border-blue-500 bg-blue-500/10"
                        : "border-line bg-navy-900/40 hover:border-navy-700 hover:bg-navy-800/50"
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <Icon className={`h-4 w-4 ${active ? "text-blue-300" : "text-slate-400"}`} />
                      <span className="text-sm font-semibold text-slate-100">{p.title}</span>
                      {p.default_mode === "active" && (
                        <span className="ml-auto chip border-amber-500/40 bg-amber-500/10 text-amber-300">active</span>
                      )}
                    </div>
                    <p className="mt-1.5 text-[12px] leading-relaxed text-slate-400">{p.description}</p>
                    <p className="mt-2 text-[11px] text-slate-500">
                      {p.modules.length} module{p.modules.length === 1 ? "" : "s"} in this build
                      {p.unavailable.length > 0 ? ` · ${p.unavailable.length} not yet available` : ""}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Mode */}
          <div className="card p-5">
            <div className="label">Reconnaissance mode</div>
            <div className="grid gap-3 md:grid-cols-2">
              <button
                type="button"
                onClick={() => { setMode("passive"); setAuthorized(false); }}
                className={`rounded-xl border p-4 text-left ${
                  mode === "passive" ? "border-emerald-500/60 bg-emerald-500/10" : "border-line bg-navy-900/40"
                }`}
              >
                <div className="text-sm font-semibold text-slate-100">Passive</div>
                <p className="mt-1 text-[12px] text-slate-400">
                  No packets to the target. RDAP, DNS resolvers, certificate transparency and passive
                  sources only. Default.
                </p>
              </button>
              <button
                type="button"
                onClick={() => setMode("active")}
                className={`rounded-xl border p-4 text-left ${
                  mode === "active" ? "border-amber-500/60 bg-amber-500/10" : "border-line bg-navy-900/40"
                }`}
              >
                <div className="text-sm font-semibold text-slate-100">Active</div>
                <p className="mt-1 text-[12px] text-slate-400">
                  Contacts the target: HTTP/TLS probing, fingerprinting, WAF detection and — when
                  selected — port scanning. Authorization required.
                </p>
              </button>
            </div>

            {mode === "active" && (
              <div className="mt-4 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
                <div className="flex items-start gap-2 text-[13px] text-amber-200">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                  <div>
                    Active reconnaissance sends traffic directly to the target and is visible to its
                    owners. Only proceed if you have explicit authorization for this scope.
                  </div>
                </div>
                <label className="mt-3 flex cursor-pointer items-start gap-2 text-[13px] text-slate-200">
                  <input
                    type="checkbox"
                    className="mt-0.5 h-4 w-4 accent-amber-500"
                    checked={authorized}
                    onChange={(e) => setAuthorized(e.target.checked)}
                  />
                  I confirm I am authorized to perform active reconnaissance against this target.
                </label>
              </div>
            )}

            {mode === "passive" && selected && selected.filtered_in_passive.length > 0 && (
              <p className="mt-3 text-[12px] text-slate-500">
                Active modules in this profile are skipped in passive mode:{" "}
                <span className="font-mono text-slate-400">{selected.filtered_in_passive.join(", ")}</span>
              </p>
            )}

            {mode === "active" && selected && selected.modules.length === 0 && (
              <p className="mt-3 text-[12px] text-amber-300">This profile has no registered modules yet.</p>
            )}
          </div>

          {/* Advanced */}
          <div className="card p-5">
            <details>
              <summary className="flex cursor-pointer items-center gap-2 text-sm font-semibold text-slate-200">
                <ChevronDown className="h-4 w-4 text-slate-400" /> Advanced settings
              </summary>
              <div className="mt-4 grid gap-4 md:grid-cols-2">
                <div>
                  <label htmlFor="label" className="label">Label (optional)</label>
                  <input id="label" className="input" placeholder="e.g. staging web tier" value={label}
                    onChange={(e) => setLabel(e.target.value)} />
                </div>
                <div>
                  <label htmlFor="note" className="label">Scope / authorization note (optional)</label>
                  <input id="note" className="input" placeholder="e.g. engagement #2026-12, scope approved"
                    value={note} onChange={(e) => setNote(e.target.value)} />
                </div>
              </div>
              {isCustom && (
                <div className="mt-4">
                  <div className="label">Custom modules</div>
                  <p className="mb-2 text-[12px] text-slate-500">
                    scope_check always runs. Select any additional module registered in this build.
                  </p>
                  <div className="grid gap-2 md:grid-cols-2">
                    {meta.modules.filter((m) => m.name !== "scope_check").map((m) => (
                      <label key={m.name} className="flex items-start gap-2 rounded-lg border border-line bg-navy-900/40 p-3 text-[12px]">
                        <input type="checkbox" className="mt-0.5 h-4 w-4 accent-blue-500"
                          checked={customModules.includes(m.name)}
                          onChange={() => toggleCustomModule(m.name)} />
                        <span>
                          <span className="font-medium text-slate-200">{m.title}</span>
                          <span className="ml-1.5 text-slate-500">({m.activity})</span>
                          <span className="block text-slate-500">{m.description}</span>
                        </span>
                      </label>
                    ))}
                  </div>
                </div>
              )}
            </details>
          </div>
        </div>

        {/* Summary column */}
        <div className="space-y-4">
          <div className="card p-5">
            <h2 className="text-sm font-semibold text-slate-200">Scan plan</h2>
            {!selected ? (
              <p className="mt-2 text-[12px] text-slate-500">Select a profile.</p>
            ) : (
              <>
                <div className="mt-3 space-y-1.5">
                  {(isCustom ? ["scope_check", ...customModules] : selected.modules).map((name) => (
                    <div key={name} className="flex items-center gap-2 text-[12px] text-slate-300">
                      <span className="h-1.5 w-1.5 rounded-full bg-blue-400" />
                      <span className="font-mono text-slate-400">{name}</span>
                      <span className="truncate text-slate-300">{moduleTitle(name)}</span>
                    </div>
                  ))}
                </div>
                {selected.unavailable.length > 0 && (
                  <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
                    Not in this build yet: <span className="font-mono">{selected.unavailable.join(", ")}</span>
                  </p>
                )}
                {mode === "passive" && selected.filtered_in_passive.length > 0 && (
                  <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
                    Skipped in passive mode: <span className="font-mono">{selected.filtered_in_passive.join(", ")}</span>
                  </p>
                )}
                <div className="mt-4 rounded-lg border border-line bg-navy-950/60 p-3 text-[12px]">
                  <div className="flex justify-between"><span className="text-slate-500">Target</span>
                    <span className="font-mono text-slate-200">{target.trim() || "—"}</span></div>
                  <div className="mt-1 flex justify-between"><span className="text-slate-500">Profile</span>
                    <span className="text-slate-200">{selected.title}</span></div>
                  <div className="mt-1 flex justify-between"><span className="text-slate-500">Mode</span>
                    <span className={mode === "active" ? "text-amber-300" : "text-emerald-300"}>{mode}</span></div>
                </div>
              </>
            )}
            {error && <div className="mt-4"><ErrorBox message={error} /></div>}
            <button type="button" className="btn btn-primary mt-4 w-full justify-center"
              onClick={submit} disabled={submitting}>
              {submitting ? "Submitting…" : mode === "active" ? "Review & start active scan" : "Start scan"}
            </button>
          </div>

          <div className="card p-5 text-[12px] leading-relaxed text-slate-400">
            <h2 className="mb-2 text-sm font-semibold text-slate-200">Scope rules</h2>
            <ul className="list-disc space-y-1 pl-4">
              <li>Public unicast targets are allowed by default.</li>
              <li>Private / loopback / link-local targets need an allowlist entry.</li>
              <li>Cloud metadata endpoints are never valid targets.</li>
              <li>Every scan and cancellation is written to the audit log.</li>
            </ul>
          </div>
        </div>
      </div>

      {confirming && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="card w-full max-w-lg border-amber-500/40 p-6">
            <div className="flex items-start justify-between gap-4">
              <div className="flex items-center gap-2 text-amber-300">
                <AlertTriangle className="h-5 w-5" />
                <h3 className="text-base font-semibold">Confirm active reconnaissance</h3>
              </div>
              <button type="button" onClick={() => setConfirming(false)} className="text-slate-400 hover:text-slate-200">
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-3 text-[13px] leading-relaxed text-slate-300">
              You are about to run <span className="font-semibold text-slate-100">active</span> modules against{" "}
              <span className="font-mono text-blue-300">{target.trim()}</span> using profile{" "}
              <span className="text-slate-100">{selected?.title}</span>.
            </p>
            <ul className="mt-3 list-disc space-y-1 pl-5 text-[12px] text-slate-400">
              <li>Traffic will originate from this machine and reach the target.</li>
              <li>Port/service modules are excluded unless the profile includes them.</li>
              <li>The authorization confirmation is stored with the scan record.</li>
            </ul>
            <div className="mt-5 flex justify-end gap-2">
              <button type="button" className="btn" onClick={() => setConfirming(false)} disabled={submitting}>
                Cancel
              </button>
              <button type="button" className="btn btn-primary" onClick={() => void doSubmit()} disabled={submitting}>
                {submitting ? "Starting…" : "Confirm & start scan"}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
