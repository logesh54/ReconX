import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { switchApiWorkspace } from "./api";
import { useAuth } from "./AuthContext";
import type { WorkspaceClient, WorkspaceProject } from "./types";
import AccessDenied from "./pages/AccessDenied";
import { Spinner } from "./components/ui";

interface WorkspaceSelection {
  clientId: number;
  projectId: number;
}

interface WorkspaceContextValue {
  clients: WorkspaceClient[];
  client: WorkspaceClient;
  project: WorkspaceProject;
  role: string;
  roleLabel: string;
  workspaceKey: string;
  isSuperAdmin: boolean;
  canWrite: boolean;
  canAdmin: boolean;
  selectClient: (clientId: number) => void;
  selectProject: (projectId: number) => void;
}

const WorkspaceContext = createContext<WorkspaceContextValue | null>(null);

function pickDefault(clients: WorkspaceClient[]): WorkspaceSelection | null {
  for (const c of clients) {
    if (c.projects.length > 0) {
      return { clientId: c.client_id, projectId: c.projects[0].project_id };
    }
  }
  return null;
}

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const { workspaces, user } = useAuth();
  const [selection, setSelection] = useState<WorkspaceSelection | null>(null);
  const [epoch, setEpoch] = useState(0);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    if (ready) return;
    const def = pickDefault(workspaces);
    if (def) {
      switchApiWorkspace(def.clientId, def.projectId);
      setSelection(def);
      setEpoch((v) => v + 1);
    }
    setReady(true);
  }, [ready, workspaces]);

  const switchTo = useCallback(
    (clientId: number, projectId: number) => {
      if (selection && selection.clientId === clientId && selection.projectId === projectId) return;
      // Abort in-flight tenant requests and ignore late responses from the old workspace.
      switchApiWorkspace(clientId, projectId);
      setSelection({ clientId, projectId });
      setEpoch((v) => v + 1);
    },
    [selection],
  );

  const selectClient = useCallback(
    (clientId: number) => {
      const c = workspaces.find((w) => w.client_id === clientId);
      if (!c || c.projects.length === 0) return;
      switchTo(clientId, c.projects[0].project_id);
    },
    [workspaces, switchTo],
  );

  const selectProject = useCallback(
    (projectId: number) => {
      if (!selection) return;
      const c = workspaces.find((w) => w.client_id === selection.clientId);
      if (!c || !c.projects.some((p) => p.project_id === projectId)) return;
      switchTo(selection.clientId, projectId);
    },
    [workspaces, selection, switchTo],
  );

  const value = useMemo<WorkspaceContextValue | null>(() => {
    if (!selection) return null;
    const client = workspaces.find((c) => c.client_id === selection.clientId);
    const project = client?.projects.find((p) => p.project_id === selection.projectId);
    if (!client || !project) return null;
    const role = client.role;
    return {
      clients: workspaces,
      client,
      project,
      role,
      roleLabel: client.role_label,
      workspaceKey: `${client.client_id}:${project.project_id}:${epoch}`,
      isSuperAdmin: role === "super_admin" || Boolean(user?.is_super_admin),
      canWrite: ["super_admin", "client_admin", "security_admin"].includes(role),
      canAdmin: ["super_admin", "client_admin"].includes(role),
      selectClient,
      selectProject,
    };
  }, [selection, workspaces, epoch, user, selectClient, selectProject]);

  if (!ready) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Spinner label="Preparing workspace…" />
      </div>
    );
  }
  if (!value) {
    return (
      <AccessDenied
        title="No workspace assigned"
        message="Your account has no authorized client/project workspace yet. Ask a Super Admin or Client Admin to grant membership."
      />
    );
  }

  return <WorkspaceContext.Provider value={value}>{children}</WorkspaceContext.Provider>;
}

export function useWorkspace(): WorkspaceContextValue {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) throw new Error("useWorkspace must be used inside WorkspaceProvider");
  return ctx;
}
