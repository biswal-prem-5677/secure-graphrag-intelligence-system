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

interface QuotaSummary {
  plan_tier: string;
  daily_count: number;
  daily_limit: number;
}

interface NavSection {
  title: string;
  items: { href: string; label: string }[];
}

function buildNavSections(user: CurrentUser | null): NavSection[] {
  if (!user) {
    return [
      {
        title: "Welcome & Auth",
        items: [
          { href: "/", label: "System Overview" },
          { href: "/login", label: "Sign In / Register" },
        ],
      },
      {
        title: "Information",
        items: [
          { href: "/about", label: "About GraphRAG" },
          { href: "/trust", label: "Trust & Security" },
          { href: "/contact", label: "Contact" },
        ],
      },
    ];
  }

  const sections: NavSection[] = [
    {
      title: "Investigation",
      items: [
        { href: "/dashboard", label: "Threat Workbench" },
        { href: "/billing", label: "Usage & Plans" },
      ],
    },
  ];

  if (user.role === "admin") {
    sections.push({
      title: "Operations (Admin)",
      items: [
        { href: "/admin/observability", label: "Telemetry & Health" },
        { href: "/admin/quality", label: "AI Quality & Evals" },
      ],
    });
  }

  sections.push({
    title: "Account",
    items: [
      { href: "/profile", label: "Analyst Profile" },
      { href: "/settings", label: "Configuration" },
      { href: "/login", label: "Switch Account" },
    ],
  });

  return sections;
}

export default function Sidebar() {
  const pathname = usePathname();
  const router = useRouter();
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [quota, setQuota] = useState<QuotaSummary | null>(null);
  const [health, setHealth] = useState<HealthSummary | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    fetch("/api/v1/auth/me", { credentials: "include", cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        setUser(data);
        if (data?.username) {
          fetch("/api/v1/billing/subscription", { credentials: "include", cache: "no-store" })
            .then((res) => (res.ok ? res.json() : null))
            .then((q) => {
              if (q && typeof q.daily_limit === "number") {
                setQuota({
                  plan_tier: q.plan_tier || "free",
                  daily_count: q.daily_count ?? 0,
                  daily_limit: q.daily_limit ?? 20,
                });
              }
            })
            .catch(() => setQuota(null));
        } else {
          setQuota(null);
        }
      })
      .catch(() => {
        setUser(null);
        setQuota(null);
      });

    fetch("/health")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => setHealth(data))
      .catch(() => setHealth(null));
  }, [pathname]);

  const handleLogout = async () => {
    await fetch("/api/v1/auth/logout", { method: "POST", credentials: "include" }).catch(() => null);
    setUser(null);
    setQuota(null);
    router.push("/login");
    router.refresh();
  };

  const navSections = buildNavSections(user);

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
          {navSections.map((sec) => (
            <div key={sec.title} className="sidebar-group">
              <div className="sidebar-section-title">{sec.title}</div>
              {sec.items.map((item) => {
                const isActive = pathname === item.href;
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
            <>
              <div className="sidebar-user-card">
                <div>
                  <div className="sidebar-username">@{user.username}</div>
                  <div className="sidebar-userrole">{user.role.toUpperCase()} SESSION</div>
                </div>
                <button type="button" className="sidebar-signout" onClick={handleLogout}>
                  Sign Out
                </button>
              </div>
              {quota && (
                <div className="sidebar-quota-pill">
                  <span>Daily Quota ({quota.plan_tier.toUpperCase()})</span>
                  <strong>{quota.daily_count} / {quota.daily_limit}</strong>
                </div>
              )}
            </>
          ) : (
            <Link href="/login" className="sidebar-login-cta" onClick={() => setMobileOpen(false)}>
              Sign In to Workbench &rarr;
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
