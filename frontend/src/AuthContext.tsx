import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api, clearApiAuth, setApiCsrf } from "./api";
import type { AuthPayload, AuthUser, WorkspaceClient } from "./types";

export type AuthState = "loading" | "unauthenticated" | "authenticated";

interface AuthContextValue {
  status: AuthState;
  user: AuthUser | null;
  workspaces: WorkspaceClient[];
  sessionMessage: string | null;
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  refresh: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthState>("loading");
  const [user, setUser] = useState<AuthUser | null>(null);
  const [workspaces, setWorkspaces] = useState<WorkspaceClient[]>([]);
  const [sessionMessage, setSessionMessage] = useState<string | null>(null);
  const hadAuth = useRef(false);
  const autoBusy = useRef(false);

  const applyPayload = useCallback((payload: AuthPayload) => {
    setApiCsrf(payload.csrf_token);
    hadAuth.current = true;
    setUser(payload.user);
    setWorkspaces(payload.workspaces?.clients ?? []);
    setStatus("authenticated");
    setSessionMessage(null);
  }, []);

  const clearState = useCallback((message: string | null) => {
    clearApiAuth();
    hadAuth.current = false;
    setUser(null);
    setWorkspaces([]);
    setStatus("unauthenticated");
    setSessionMessage(message);
  }, []);

  /** No login form: loopback requests auto-enter as local Super Admin. */
  const autoEnter = useCallback(async () => {
    if (autoBusy.current) return;
    autoBusy.current = true;
    try {
      const payload = await api.localSession();
      applyPayload(payload);
    } catch {
      clearState("Unable to open a local ReconX session. Open the dashboard on the ReconX host and reload.");
    } finally {
      autoBusy.current = false;
    }
  }, [applyPayload, clearState]);

  const refresh = useCallback(async () => {
    try {
      const payload = await api.me();
      applyPayload(payload);
    } catch {
      await autoEnter();
    }
  }, [applyPayload, autoEnter]);

  useEffect(() => {
    let stop = false;
    const bootstrap = async () => {
      try {
        const payload = await api.me();
        if (!stop) applyPayload(payload);
      } catch {
        if (!stop) await autoEnter();
      }
    };
    void bootstrap();
    const onUnauthorized = () => {
      if (hadAuth.current) {
        clearState(null);
        void autoEnter();
      }
    };
    window.addEventListener("reconx:unauthorized", onUnauthorized);
    return () => {
      stop = true;
      window.removeEventListener("reconx:unauthorized", onUnauthorized);
    };
  }, [applyPayload, autoEnter, clearState]);

  const changePassword = useCallback(
    async (currentPassword: string, newPassword: string) => {
      await api.changePassword(currentPassword, newPassword);
      clearState("Password changed. Reopening local session…");
      await autoEnter();
    },
    [clearState, autoEnter],
  );

  const value = useMemo<AuthContextValue>(
    () => ({ status, user, workspaces, sessionMessage, changePassword, refresh }),
    [status, user, workspaces, sessionMessage, changePassword, refresh],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
