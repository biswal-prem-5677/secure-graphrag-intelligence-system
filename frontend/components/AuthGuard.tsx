"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";

export interface AuthUser {
  id: number;
  username: string;
  email?: string;
  role: string;
  disabled?: boolean;
}

interface AuthContextValue {
  user: AuthUser | null;
  refreshAuth: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue>({
  user: null,
  refreshAuth: async () => {},
});

export function useAuth(): AuthContextValue {
  return useContext(AuthContext);
}

interface AuthGuardProps {
  children: ReactNode;
  requiredRole?: "admin";
}

type GuardStatus = "checking" | "authorized" | "unauthenticated" | "forbidden";

export default function AuthGuard({ children, requiredRole }: AuthGuardProps) {
  const router = useRouter();
  const pathname = usePathname() || "/dashboard";
  const [status, setStatus] = useState<GuardStatus>("checking");
  const [user, setUser] = useState<AuthUser | null>(null);

  const verifySession = useCallback(async () => {
    try {
      const res = await fetch("/api/v1/auth/me", {
        credentials: "include",
        cache: "no-store",
      });
      if (!res.ok) {
        setUser(null);
        setStatus("unauthenticated");
        const target = `/login?next=${encodeURIComponent(pathname)}`;
        router.replace(target);
        return;
      }
      const data = (await res.json()) as AuthUser;
      if (!data?.username || data.disabled) {
        setUser(null);
        setStatus("unauthenticated");
        router.replace(`/login?next=${encodeURIComponent(pathname)}`);
        return;
      }
      if (requiredRole === "admin" && data.role !== "admin") {
        setUser(data);
        setStatus("forbidden");
        return;
      }
      setUser(data);
      setStatus("authorized");
    } catch {
      setUser(null);
      setStatus("unauthenticated");
      router.replace(`/login?next=${encodeURIComponent(pathname)}`);
    }
  }, [pathname, requiredRole, router]);

  useEffect(() => {
    verifySession();
  }, [verifySession]);

  if (status === "checking") {
    return (
      <div className="auth-gate-shell" aria-busy="true" aria-live="polite">
        <div className="auth-gate-card">
          <div className="auth-gate-spinner" />
          <div className="auth-gate-eyebrow">Session Verification</div>
          <h2 className="auth-gate-title">Checking HttpOnly Session</h2>
          <p className="auth-gate-copy">
            Verifying your encrypted authentication cookie and role permissions before loading workspace data.
          </p>
        </div>
      </div>
    );
  }

  if (status === "unauthenticated") {
    const loginHref = `/login?next=${encodeURIComponent(pathname)}`;
    return (
      <div className="auth-gate-shell">
        <div className="auth-gate-card">
          <span className="tag tag-warning">401 Unauthorized</span>
          <h2 className="auth-gate-title" style={{ marginTop: "0.75rem" }}>
            Authentication Required
          </h2>
          <p className="auth-gate-copy">
            Sign in with your analyst or administrator credentials to access this workspace. Redirecting to sign in...
          </p>
          <div className="auth-gate-actions">
            <Link href={loginHref} className="btn btn-primary">
              Sign In to Continue
            </Link>
            <Link href="/" className="btn btn-secondary">
              System Overview
            </Link>
          </div>
        </div>
      </div>
    );
  }

  if (status === "forbidden" && user) {
    return (
      <div className="auth-gate-shell">
        <div className="auth-gate-card">
          <span className="tag tag-danger">403 Forbidden</span>
          <h2 className="auth-gate-title" style={{ marginTop: "0.75rem" }}>
            Administrator Role Required
          </h2>
          <p className="auth-gate-copy">
            Signed in as <strong>{user.username}</strong> (role: <code>{user.role}</code>). Telemetry and evaluation
            controls are restricted to administrators.
          </p>
          <div className="auth-gate-actions">
            <Link href="/dashboard" className="btn btn-primary">
              Return to Threat Workbench
            </Link>
          </div>
        </div>
      </div>
    );
  }

  return (
    <AuthContext.Provider value={{ user, refreshAuth: verifySession }}>
      {children}
    </AuthContext.Provider>
  );
}
