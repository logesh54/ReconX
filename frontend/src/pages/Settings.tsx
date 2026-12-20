import { useCallback, useEffect, useState } from "react";
import { Database, Save, Settings as SettingsIcon, ShieldCheck } from "lucide-react";
import { api } from "../api";
import type { AuditItem, SettingItem } from "../types";
import { ErrorBox, PageHeader, Spinner, fmtTime } from "../components/ui";

type FormState = Record<string, string>;

function toForm(items: SettingItem[]): FormState {
  const out: FormState = {};
  for (const it of items) {
    if (it.is_secret) out[it.key] = "";
    else if (Array.isArray(it.value)) out[it.key] = (it.value as string[]).join("\n");
    else out[it.key] = it.value === null || it.value === undefined ? "" : String(it.value);
  }
  return out;
}

const GROUP_TITLES: Record<string, { title: string; icon: React.ComponentType<{ className?: string }> }> = {
  security: { title: "Security & scope", icon: ShieldCheck },
  scanning: { title: "Scanning", icon: SettingsIcon },
  integrations: { title: "Integrations (optional API keys)", icon: SettingsIcon },
  database: { title: "Database & backups", icon: Database },
};

export default function Settings() {
  const [items, setItems] = useState<SettingItem[]>([]);
  const [form, setForm] = useState<FormState>({});
  const [audit, setAudit] = useState<AuditItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([api.settings(), api.audit(15)]);
      setItems(s.items);
      setForm(toForm(s.items));
      setAudit(a.items);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const set = (key: string, value: string) => {
    setForm((f) => ({ ...f, [key]: value }));
    setSaved(null);
  };

  const save = async () => {
    setError(null);
    setSaved(null);
    const updates: Record<string, unknown> = {};
    for (const it of items) {
      const cur = form[it.key] ?? "";
      if (it.is_secret) {
        if (cur.trim() !== "") updates[it.key] = cur.trim();
        continue;
      }
      if (it.type === "int") {
        if (cur.trim() === String(it.value)) continue;
        const n = Number(cur);
        if (!Number.isFinite(n) || !Number.isInteger(n)) {
          setError(`${it.label}: enter a whole number.`);
          return;
        }
        updates[it.key] = n;
      } else if (it.type === "list_str") {
        const arr = cur.split("\n").map((v) => v.trim()).filter(Boolean);
        const old = Array.isArray(it.value) ? (it.value as string[]) : [];
        if (JSON.stringify(arr) !== JSON.stringify(old)) updates[it.key] = arr;
      } else if (cur !== String(it.value ?? "")) {
        updates[it.key] = cur;
      }
    }
    if (Object.keys(updates).length === 0) {
      setSaved("Nothing changed.");
      return;
    }
    setSaving(true);
    try {
      const res = await api.updateSettings(updates);
      setItems(res.items);
      setForm(toForm(res.items));
      setSaved(`Saved ${res.updated.length} setting${res.updated.length === 1 ? "" : "s"}.`);
      const a = await api.audit(15);
      setAudit(a.items);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };

  if (loading) return <Spinner label="Loading settings…" />;

  const groups = Array.from(new Set(items.map((i) => i.group)));

  return (
    <>
      <PageHeader
        title="Settings"
        subtitle="Stored locally in the ReconX database. Secrets are write-only: the API never returns them."
      >
        <button type="button" className="btn btn-primary" onClick={() => void save()} disabled={saving}>
          <Save className="h-4 w-4" /> {saving ? "Saving…" : "Save changes"}
        </button>
      </PageHeader>

      {error && <div className="mb-4"><ErrorBox message={error} /></div>}
      {saved && (
        <div className="mb-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-[13px] text-emerald-200">
          {saved}
        </div>
      )}

      <div className="space-y-4">
        {groups.map((group) => {
          const meta = GROUP_TITLES[group] ?? { title: group, icon: SettingsIcon };
          const Icon = meta.icon;
          return (
            <div key={group} className="card p-5">
              <div className="mb-4 flex items-center gap-2">
                <Icon className="h-4 w-4 text-blue-300" />
                <h2 className="text-sm font-semibold text-slate-200">{meta.title}</h2>
              </div>
              <div className="grid gap-5 md:grid-cols-2">
                {items
                  .filter((i) => i.group === group)
                  .map((it) => (
                    <div key={it.key} className={it.type === "list_str" ? "md:col-span-2" : ""}>
                      <label htmlFor={it.key} className="label">
                        {it.label}
                        {it.is_secret && (
                          <span className="ml-2 normal-case tracking-normal text-slate-500">
                            ({it.is_set ? "set" : "not set"})
                          </span>
                        )}
                      </label>
                      {it.type === "list_str" ? (
                        <textarea
                          id={it.key}
                          className="input font-mono text-[12px]"
                          rows={3}
                          spellCheck={false}
                          placeholder={"one entry per line — CIDR, IP, domain or *.domain"}
                          value={form[it.key] ?? ""}
                          onChange={(e) => set(it.key, e.target.value)}
                        />
                      ) : it.type === "int" ? (
                        <input
                          id={it.key}
                          type="number"
                          className="input"
                          min={it.min ?? undefined}
                          max={it.max ?? undefined}
                          value={form[it.key] ?? ""}
                          onChange={(e) => set(it.key, e.target.value)}
                        />
                      ) : it.choices.length > 0 ? (
                        <select
                          id={it.key}
                          className="input"
                          value={form[it.key] ?? ""}
                          onChange={(e) => set(it.key, e.target.value)}
                        >
                          {it.choices.map((c) => (
                            <option key={c} value={c}>{c}</option>
                          ))}
                        </select>
                      ) : (
                        <input
                          id={it.key}
                          type={it.is_secret ? "password" : "text"}
                          className="input"
                          autoComplete="off"
                          spellCheck={false}
                          placeholder={it.is_secret ? "leave empty to keep unchanged" : it.help}
                          value={form[it.key] ?? ""}
                          onChange={(e) => set(it.key, e.target.value)}
                        />
                      )}
                      <p className="mt-1 text-[11px] text-slate-500">
                        {it.help} <span className="font-mono text-slate-600">({it.key})</span>
                      </p>
                    </div>
                  ))}
              </div>
            </div>
          );
        })}
      </div>

      <div className="card mt-4 p-5">
        <h2 className="text-sm font-semibold text-slate-200">Database backups</h2>
        <p className="mt-1 text-[12px] text-slate-400">
          Backups are written to <span className="font-mono">~/.local/share/reconx/backups/</span> before
          migrations and restores, and rotated by the retention setting.
        </p>
        <pre className="mt-3 overflow-auto rounded-lg border border-line bg-navy-950/80 p-3 text-[11px] leading-relaxed text-slate-300">{`reconx db backup [--label note]     # consistent SQLite online backup (works while running)
reconx db backups                  # list backups
reconx db restore <file>           # restore (server stopped; current DB backed up first)
reconx db migrate                  # run pending migrations (auto-backup first)`}</pre>
      </div>

      <div className="card mt-4">
        <div className="px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-200">Recent audit events</h2>
          <p className="mt-0.5 text-[11px] text-slate-500">
            State changes only — secret values are never written to the audit log.
          </p>
        </div>
        {audit.length === 0 ? (
          <div className="px-5 pb-5 text-[13px] text-slate-500">No audit events yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Object</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {audit.map((a) => (
                  <tr key={a.id}>
                    <td className="whitespace-nowrap text-slate-400">{fmtTime(a.ts)}</td>
                    <td className="text-slate-300">{a.actor}</td>
                    <td className="font-mono text-[12px] text-blue-200">{a.action}</td>
                    <td className="text-slate-400">{a.object_type ?? "—"}{a.object_id ? ` #${a.object_id}` : ""}</td>
                    <td className="max-w-md truncate font-mono text-[11px] text-slate-500">
                      {a.detail ? JSON.stringify(a.detail) : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
