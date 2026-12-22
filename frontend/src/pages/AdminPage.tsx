import { useCallback, useEffect, useMemo, useState } from "react";
import { Building2, FolderKanban, Plus, RefreshCw, Shield, UserPlus, Users } from "lucide-react";
import { api, ApiError } from "../api";
import { useAuth } from "../AuthContext";
import { useWorkspace } from "../WorkspaceContext";
import type {
  AdminProject,
  AdminUser,
  ClientMembershipRow,
  ProjectMembershipRow,
  WorkspaceClient,
} from "../types";
import { ErrorBox, PageHeader, Spinner, fmtTime } from "../components/ui";

function errText(e: unknown): string {
  if (e instanceof ApiError) return `${e.message} (${e.code})`;
  return e instanceof Error ? e.message : String(e);
}

export default function AdminPage() {
  const { user, workspaces, refresh } = useAuth();
  const { client: activeClient } = useWorkspace();
  const isSuperAdmin = Boolean(user?.is_super_admin);
  const isClientAdmin = activeClient.role === "client_admin";

  const clients = useMemo(() => workspaces, [workspaces]);
  const [clientId, setClientId] = useState<number>(activeClient.client_id);
  const [projects, setProjects] = useState<AdminProject[]>([]);
  const [projectId, setProjectId] = useState<number | null>(null);
  const [clientMembers, setClientMembers] = useState<ClientMembershipRow[]>([]);
  const [projectMembers, setProjectMembers] = useState<ProjectMembershipRow[]>([]);
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const [newClient, setNewClient] = useState({ name: "", slug: "", description: "" });
  const [newProject, setNewProject] = useState({ name: "", slug: "", description: "" });
  const [newUser, setNewUser] = useState({ username: "", displayName: "", secret: "", superAdmin: false });
  const [clientMemberForm, setClientMemberForm] = useState({ userId: "", role: "client_viewer" });
  const [projectMemberForm, setProjectMemberForm] = useState({ userId: "" });
  const [busy, setBusy] = useState(false);

  const selectedClient: WorkspaceClient | undefined = clients.find((c) => c.client_id === clientId);

  const loadUsers = useCallback(async () => {
    if (!isSuperAdmin) {
      setUsers([]);
      return;
    }
    const res = await api.users();
    setUsers(res.items);
  }, [isSuperAdmin]);

  const loadClient = useCallback(async (cid: number) => {
    const [proj, cm] = await Promise.all([
      api.clientProjects(cid),
      api.clientMemberships(cid).catch(() => ({ items: [] as ClientMembershipRow[] })),
    ]);
    setProjects(proj.items);
    setClientMembers(cm.items);
    setProjectId(proj.items.length ? proj.items[0].id : null);
  }, []);

  const loadProjectMembers = useCallback(async (pid: number | null) => {
    if (pid === null) {
      setProjectMembers([]);
      return;
    }
    const res = await api.projectMemberships(pid);
    setProjectMembers(res.items);
  }, []);

  const reload = useCallback(async () => {
    setError(null);
    try {
      await Promise.all([loadUsers(), loadClient(clientId)]);
      if (projectId !== null) await loadProjectMembers(projectId);
    } catch (e) {
      setError(errText(e));
    } finally {
      setLoading(false);
    }
  }, [clientId, projectId, loadUsers, loadClient, loadProjectMembers]);

  useEffect(() => {
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [clientId, projectId]);

  useEffect(() => {
    if (projectId !== null) void loadProjectMembers(projectId).catch((e) => setError(errText(e)));
  }, [projectId, loadProjectMembers]);

  useEffect(() => {
    if (!clients.some((c) => c.client_id === clientId) && clients.length > 0) {
      setClientId(clients[0].client_id);
    }
  }, [clients, clientId]);

  const run = async (fn: () => Promise<void>, success: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn();
      setNotice(success);
      await reload();
      await refresh();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  };

  if (loading) return <Spinner label="Loading administration…" />;

  const canManageThisClient = isSuperAdmin || (isClientAdmin && selectedClient?.role === "client_admin");

  return (
    <>
      <PageHeader
        title="Administration"
        subtitle="Clients, projects, users and role memberships. The backend enforces every permission; menus are convenience only."
      >
        <button type="button" className="btn" onClick={() => void reload()} disabled={busy}>
          <RefreshCw className="h-4 w-4" /> Refresh
        </button>
      </PageHeader>

      {error && <div className="mb-4"><ErrorBox message={error} /></div>}
      {notice && (
        <div className="mb-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-[13px] text-emerald-200">
          {notice}
        </div>
      )}

      <div className="mb-4 card p-4">
        <label className="label" htmlFor="admin-client">Client</label>
        <select
          id="admin-client"
          className="input max-w-md"
          value={clientId}
          onChange={(e) => setClientId(Number(e.target.value))}
          disabled={busy}
        >
          {clients.map((c) => (
            <option key={c.client_id} value={c.client_id}>
              {c.client_name} ({c.client_id})
            </option>
          ))}
        </select>
        <div className="mt-2 text-[12px] text-slate-500">
          Your role in this client: <span className="text-slate-300">{selectedClient?.role_label ?? "—"}</span>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <section className="card p-5">
          <div className="mb-3 flex items-center gap-2">
            <FolderKanban className="h-4 w-4 text-blue-300" />
            <h2 className="text-sm font-semibold text-slate-200">Projects</h2>
          </div>
          {projects.length === 0 ? (
            <p className="text-[13px] text-slate-500">No projects yet.</p>
          ) : (
            <div className="max-h-72 overflow-auto">
              <table className="table-base table-compact">
                <thead>
                  <tr><th>ID</th><th>Name</th><th>Slug</th><th>Select</th></tr>
                </thead>
                <tbody>
                  {projects.map((p) => (
                    <tr key={p.id} className={projectId === p.id ? "bg-blue-500/10" : ""}>
                      <td className="font-mono">{p.id}</td>
                      <td>{p.name}</td>
                      <td className="font-mono text-[11px] text-slate-400">{p.slug}</td>
                      <td>
                        <button type="button" className="btn px-2 py-1 text-[11px]" onClick={() => setProjectId(p.id)}>
                          {projectId === p.id ? "Selected" : "Members"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {canManageThisClient && (
            <form
              className="mt-4 grid gap-2 border-t border-line pt-4 md:grid-cols-3"
              onSubmit={(e) => {
                e.preventDefault();
                void run(async () => {
                  await api.createProject(
                    clientId,
                    newProject.name.trim(),
                    newProject.slug.trim(),
                    newProject.description.trim(),
                  );
                  setNewProject({ name: "", slug: "", description: "" });
                }, "Project created.");
              }}
            >
              <input
                className="input"
                placeholder="Project name"
                value={newProject.name}
                onChange={(e) => setNewProject({ ...newProject, name: e.target.value })}
                required
              />
              <input
                className="input"
                placeholder="project-slug"
                value={newProject.slug}
                onChange={(e) => setNewProject({ ...newProject, slug: e.target.value })}
                required
              />
              <button type="submit" className="btn btn-primary justify-center" disabled={busy}>
                <Plus className="h-4 w-4" /> Add project
              </button>
            </form>
          )}
        </section>

        <section className="card p-5">
          <div className="mb-3 flex items-center gap-2">
            <Building2 className="h-4 w-4 text-blue-300" />
            <h2 className="text-sm font-semibold text-slate-200">New client</h2>
          </div>
          {!isSuperAdmin ? (
            <p className="text-[13px] text-slate-500">Only Super Admins can create clients.</p>
          ) : (
            <form
              className="grid gap-2 md:grid-cols-2"
              onSubmit={(e) => {
                e.preventDefault();
                void run(async () => {
                  const c = await api.createClient(
                    newClient.name.trim(),
                    newClient.slug.trim(),
                    newClient.description.trim(),
                  );
                  setNewClient({ name: "", slug: "", description: "" });
                  setClientId(c.id);
                  await reload();
                }, "Client created.");
              }}
            >
              <input
                className="input"
                placeholder="Client name"
                value={newClient.name}
                onChange={(e) => setNewClient({ ...newClient, name: e.target.value })}
                required
              />
              <input
                className="input"
                placeholder="client-slug"
                value={newClient.slug}
                onChange={(e) => setNewClient({ ...newClient, slug: e.target.value })}
                required
              />
              <input
                className="input md:col-span-2"
                placeholder="Description (optional)"
                value={newClient.description}
                onChange={(e) => setNewClient({ ...newClient, description: e.target.value })}
              />
              <button type="submit" className="btn btn-primary justify-center md:col-span-2" disabled={busy}>
                <Plus className="h-4 w-4" /> Create client
              </button>
            </form>
          )}
        </section>
      </div>

      <section className="mt-4 card p-5">
        <div className="mb-3 flex items-center gap-2">
          <Shield className="h-4 w-4 text-blue-300" />
          <h2 className="text-sm font-semibold text-slate-200">Client memberships</h2>
        </div>
        {clientMembers.length === 0 ? (
          <p className="text-[13px] text-slate-500">No client memberships.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base table-compact">
              <thead>
                <tr><th>User</th><th>Role</th><th>Since</th><th /></tr>
              </thead>
              <tbody>
                {clientMembers.map((m) => (
                  <tr key={m.id}>
                    <td>{m.username ?? m.user_id} <span className="text-slate-500">#{m.user_id}</span></td>
                    <td>{m.role_label}</td>
                    <td>{fmtTime(m.created_at)}</td>
                    <td className="text-right">
                      {isSuperAdmin && m.role !== "super_admin" && (
                        <button
                          type="button"
                          className="btn btn-danger px-2 py-1 text-[11px]"
                          disabled={busy}
                          onClick={() =>
                            void run(async () => {
                              await api.removeClientMembership(clientId, m.user_id);
                            }, "Client membership removed.")
                          }
                        >
                          Remove
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {isSuperAdmin && (
          <form
            className="mt-3 flex flex-wrap items-end gap-2 border-t border-line pt-3"
            onSubmit={(e) => {
              e.preventDefault();
              void run(async () => {
                await api.addClientMembership(clientId, Number(clientMemberForm.userId), clientMemberForm.role);
                setClientMemberForm({ userId: "", role: "client_viewer" });
              }, "Client membership added.");
            }}
          >
            <div>
              <label className="label" htmlFor="cm-user">User ID</label>
              <input
                id="cm-user"
                className="input w-28"
                inputMode="numeric"
                value={clientMemberForm.userId}
                onChange={(e) => setClientMemberForm({ ...clientMemberForm, userId: e.target.value })}
                required
              />
            </div>
            <div>
              <label className="label" htmlFor="cm-role">Role</label>
              <select
                id="cm-role"
                className="input"
                value={clientMemberForm.role}
                onChange={(e) => setClientMemberForm({ ...clientMemberForm, role: e.target.value })}
              >
                <option value="client_admin">Client Admin</option>
                <option value="security_admin">Security Admin</option>
                <option value="client_viewer">Client Viewer</option>
              </select>
            </div>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              <UserPlus className="h-4 w-4" /> Add membership
            </button>
            {users.length > 0 && (
              <span className="text-[11px] text-slate-500">
                Users: {users.filter((u) => !u.is_system).map((u) => `#${u.id} ${u.username}`).join(", ")}
              </span>
            )}
          </form>
        )}
      </section>

      <section className="mt-4 card p-5">
        <div className="mb-3 flex items-center gap-2">
          <Users className="h-4 w-4 text-blue-300" />
          <h2 className="text-sm font-semibold text-slate-200">Project memberships</h2>
        </div>
        {projectId === null ? (
          <p className="text-[13px] text-slate-500">Select a project above.</p>
        ) : (
          <>
            <p className="mb-2 text-[12px] text-slate-500">
              Project <span className="font-mono text-slate-300">#{projectId}</span>
            </p>
            {projectMembers.length === 0 ? (
              <p className="text-[13px] text-slate-500">No explicit project grants.</p>
            ) : (
              <table className="table-base table-compact">
                <thead>
                  <tr><th>User</th><th>Client role</th><th>Granted</th><th /></tr>
                </thead>
                <tbody>
                  {projectMembers.map((m) => (
                    <tr key={m.id}>
                      <td>{m.username ?? m.user_id} <span className="text-slate-500">#{m.user_id}</span></td>
                      <td>{m.client_role ?? "—"}</td>
                      <td>{fmtTime(m.created_at)}</td>
                      <td className="text-right">
                        <button
                          type="button"
                          className="btn btn-danger px-2 py-1 text-[11px]"
                          disabled={busy}
                          onClick={() =>
                            void run(async () => {
                              await api.removeProjectMembership(projectId, m.user_id);
                            }, "Project membership removed.")
                          }
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {canManageThisClient && (
              <form
                className="mt-3 flex flex-wrap items-end gap-2 border-t border-line pt-3"
                onSubmit={(e) => {
                  e.preventDefault();
                  void run(async () => {
                    await api.addProjectMembership(projectId, Number(projectMemberForm.userId));
                    setProjectMemberForm({ userId: "" });
                  }, "Project membership added.");
                }}
              >
                <div>
                  <label className="label" htmlFor="pm-user">User ID</label>
                  <input
                    id="pm-user"
                    className="input w-28"
                    inputMode="numeric"
                    value={projectMemberForm.userId}
                    onChange={(e) => setProjectMemberForm({ userId: e.target.value })}
                    required
                  />
                </div>
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  <UserPlus className="h-4 w-4" /> Grant project access
                </button>
                <span className="text-[11px] text-slate-500">User must already be a member of this client.</span>
              </form>
            )}
          </>
        )}
      </section>

      {isSuperAdmin && (
        <section className="mt-4 card p-5">
          <div className="mb-3 flex items-center gap-2">
            <Users className="h-4 w-4 text-blue-300" />
            <h2 className="text-sm font-semibold text-slate-200">Users</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="table-base table-compact">
              <thead>
                <tr><th>ID</th><th>Username</th><th>Role</th><th>Status</th><th>Last login</th><th /></tr>
              </thead>
              <tbody>
                {users.filter((u) => !u.is_system).map((u) => (
                  <tr key={u.id}>
                    <td className="font-mono">{u.id}</td>
                    <td>{u.username}</td>
                    <td>{u.is_super_admin ? "Super Admin" : "—"}</td>
                    <td className={u.is_active ? "text-emerald-300" : "text-red-300"}>
                      {u.is_active ? "active" : "disabled"}
                    </td>
                    <td>{fmtTime(u.last_login_at)}</td>
                    <td className="space-x-1 text-right">
                      <button
                        type="button"
                        className="btn px-2 py-1 text-[11px]"
                        disabled={busy}
                        onClick={() =>
                          void run(async () => {
                            await api.setSuperAdmin(u.id, !u.is_super_admin);
                          }, "Role updated.")
                        }
                      >
                        {u.is_super_admin ? "Remove Super Admin" : "Make Super Admin"}
                      </button>
                      <button
                        type="button"
                        className="btn px-2 py-1 text-[11px]"
                        disabled={busy}
                        onClick={() =>
                          void run(async () => {
                            const res = await api.revokeUserSessions(u.id);
                            setNotice(`Revoked ${res.revoked} session${res.revoked === 1 ? "" : "s"}.`);
                          }, "Sessions revoked.")
                        }
                      >
                        Revoke sessions
                      </button>
                      <button
                        type="button"
                        className={`btn px-2 py-1 text-[11px] ${u.is_active ? "btn-danger" : ""}`}
                        disabled={busy}
                        onClick={() =>
                          void run(async () => {
                            if (u.is_active) await api.disableUser(u.id);
                            else await api.enableUser(u.id);
                          }, u.is_active ? "User disabled; sessions revoked." : "User enabled.")
                        }
                      >
                        {u.is_active ? "Disable" : "Enable"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <form
            className="mt-4 grid gap-2 border-t border-line pt-4 md:grid-cols-4"
            onSubmit={(e) => {
              e.preventDefault();
              void run(async () => {
                await api.createUser(
                  newUser.username.trim(),
                  newUser.secret,
                  newUser.displayName.trim(),
                  newUser.superAdmin,
                );
                setNewUser({ username: "", displayName: "", secret: "", superAdmin: false });
              }, "User created.");
            }}
          >
            <input
              className="input"
              placeholder="username"
              autoComplete="off"
              value={newUser.username}
              onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
              required
            />
            <input
              className="input"
              placeholder="Display name"
              value={newUser.displayName}
              onChange={(e) => setNewUser({ ...newUser, displayName: e.target.value })}
            />
            <input
              className="input"
              type="password"
              placeholder="Temporary password (min 12 chars)"
              autoComplete="new-password"
              value={newUser.secret}
              onChange={(e) => setNewUser({ ...newUser, secret: e.target.value })}
              required
            />
            <div className="flex items-center gap-3">
              <label className="flex items-center gap-1.5 text-[12px] text-slate-400">
                <input
                  type="checkbox"
                  checked={newUser.superAdmin}
                  onChange={(e) => setNewUser({ ...newUser, superAdmin: e.target.checked })}
                />
                Super Admin
              </label>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                <Plus className="h-4 w-4" /> Create user
              </button>
            </div>
          </form>
        </section>
      )}
    </>
  );
}
