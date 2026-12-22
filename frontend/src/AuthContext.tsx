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
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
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

  const refresh = useCallback(async () => {
    try {
      const payload = await api.me();
      applyPayload(payload);
    } catch {
      clearState(null);
    }
  }, [applyPayload, clearState]);

  useEffect(() => {
    let stop = false;
    const bootstrap = async () => {
      try {
        const payload = await api.me();
        if (!stop) applyPayload(payload);
      } catch {
        if (!stop) {
          setUser(null);
          setWorkspaces([]);
          setStatus("unauthenticated");
        }
      }
    };
    void bootstrap();
    const onUnauthorized = () => {
      if (hadAuth.current) {
        clearState("Your session has expired or was revoked. Sign in again.");
      }
    };
    window.addEventListener("reconx:unauthorized", onUnauthorized);
    return () => {
      stop = true;
      window.removeEventListener("reconx:unauthorized", onUnauthorized);
    };
  }, [applyPayload, clearState]);

  const login = useCallback(
    async (username: string, password: string) => {
      const pre = await api.authStatus();
      setApiCsrf(pre.csrf_token);
      const payload = await api.login(username, password);
      applyPayload(payload);
    },
    [applyPayload],
  );

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Even if the session already expired, clear local state.
    }
    clearState(null);
  }, [clearState]);

  const changePassword = useCallback(
    async (currentPassword: string, newPassword: string) => {
      await api.changePassword(currentPassword, newPassword);
      clearState("Password changed. Sign in with your new password.");
    },
    [clearState],
  );

  const value = useMemo<AuthContextValue>(
    () => ({ status, user, workspaces, sessionMessage, login, logout, changePassword, refresh }),
    [status, user, workspaces, sessionMessage, login, logout, changePassword, refresh],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
