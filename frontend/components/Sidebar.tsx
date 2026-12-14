"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";

interface CurrentUser {
  id: string;
  username: string;
  role: string;
}

interface HealthSummary {
  status: string;
  version: string;
  llm_provider?: string;
  neo4j_connected?: boolean;
}

const NAV_SECTIONS = [
  {
    title: "Investigation",
    items: [
      { href: "/dashboard", label: "Threat Workbench" },
      { href: "/billing", label: "Usage & Plans" },
    ],
  },
  {
    title: "Operations",
    items: [
      { href: "/admin/observability", label: "Telemetry & Health" },
      { href: "/admin/quality", label: "AI Quality & Evals" },
    ],
  },
  {
    title: "Account",
    items: [
      { href: "/profile", label: "Analyst Profile" },
      { href: "/settings", label: "Configuration" },
      { href: "/login", label: "Sign In / Switch" },
    ],
  },
];

export default function Sidebar() {
  const pathname = usePathname();
  const router = useRouter();
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [health, setHealth] = useState<HealthSummary | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    fetch("/api/v1/auth/me", { credentials: "include" })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => setUser(data))
      .catch(() => setUser(null));

    fetch("/health")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => setHealth(data))
      .catch(() => setHealth(null));
  }, [pathname]);

  const handleLogout = async () => {
    await fetch("/api/v1/auth/logout", { method: "POST", credentials: "include" }).catch(() => null);
    setUser(null);
    router.push("/login");
  };

  return (
    <>
      <button
        type="button"
        className="mobile-nav-toggle"
        onClick={() => setMobileOpen((v) => !v)}
        aria-label="Toggle navigation"
      >
        {mobileOpen ? "Close" : "Menu"}
      </button>

      <aside className={`sidebar ${mobileOpen ? "open" : ""}`}>
        <div className="sidebar-brand">
          <div className="brand-badge">ATT&amp;CK v20.1</div>
          <h1>Secure GraphRAG</h1>
          <span>CTI Investigation Workbench</span>
        </div>

        <nav className="sidebar-nav">
          {NAV_SECTIONS.map((sec) => (
            <div key={sec.title} className="sidebar-group">
              <div className="sidebar-section-title">{sec.title}</div>
              {sec.items.map((item) => {
                const isActive = pathname === item.href || (item.href === "/dashboard" && pathname === "/");
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={() => setMobileOpen(false)}
                    className={`sidebar-link ${isActive ? "active" : ""}`}
                  >
                    <span className="nav-dot" />
                    <span>{item.label}</span>
                  </Link>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-status-box">
          <div className="sidebar-status-row">
            <span className={`status-dot ${health?.status === "healthy" ? "online" : "degraded"}`} />
            <span>{health?.llm_provider ? `LLM: ${health.llm_provider}` : "Backend Ready"}</span>
            <span className="sidebar-pill">
              {health?.neo4j_connected ? "Neo4j Live" : "In-Memory"}
            </span>
          </div>

          {user ? (
            <div className="sidebar-user-card">
              <div>
                <div className="sidebar-username">@{user.username}</div>
                <div className="sidebar-userrole">{user.role.toUpperCase()} SESSION</div>
              </div>
              <button type="button" className="sidebar-signout" onClick={handleLogout}>
                Sign Out
              </button>
            </div>
          ) : (
            <Link href="/login" className="sidebar-login-cta" onClick={() => setMobileOpen(false)}>
              Sign In to Query &rarr;
            </Link>
          )}
        </div>

        <div className="sidebar-footer">
          <span>v{health?.version || "1.8.0"}</span>
          <div className="sidebar-footer-links">
            <Link href="/about">About</Link>
            <Link href="/trust">Trust</Link>
            <Link href="/privacy">Privacy</Link>
          </div>
        </div>
      </aside>
    </>
  );
}
