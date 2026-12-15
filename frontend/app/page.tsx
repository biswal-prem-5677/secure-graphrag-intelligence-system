"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

interface SessionState {
  checked: boolean;
  authenticated: boolean;
  username?: string;
  role?: string;
}

const CAPABILITIES = [
  {
    eyebrow: "01 · Knowledge Graph",
    title: "Official MITRE ATT&CK v20.1",
    body: "Grounded across 1,827 curated threat groups, software, campaigns, mitigations, and techniques connected by 20,957 typed, source-attributed relationships.",
  },
  {
    eyebrow: "02 · Retrieval Engine",
    title: "Depth-Bounded Multi-Hop Traversal",
    body: "Executes directed Cypher path queries with hub-degree caps and deterministic provenance rather than unordered chunk fragments.",
  },
  {
    eyebrow: "03 · Claim Grounding",
    title: "ClaimVerifier v2 & Abstention",
    body: "Decomposes generated responses into atomic claims, verifies graph path support, computes heuristic confidence scores, and flags unsupported claims.",
  },
  {
    eyebrow: "04 · Fail-Closed Security",
    title: "HttpOnly Auth & Tenant Isolation",
    body: "Protects every query, memory record, and evaluation endpoint with HttpOnly JWT cookies, RBAC enforcement, SSRF/XSS sanitization, and SQL-backed daily quotas.",
  },
];

export default function HomePage() {
  const router = useRouter();
  const [session, setSession] = useState<SessionState>({
    checked: false,
    authenticated: false,
  });

  useEffect(() => {
    let active = true;
    fetch("/api/v1/auth/me", { credentials: "include", cache: "no-store" })
      .then(async (res) => {
        if (!active) return;
        if (res.ok) {
          const user = await res.json();
          if (user?.username) {
            setSession({
              checked: true,
              authenticated: true,
              username: user.username,
              role: user.role,
            });
            router.replace("/dashboard");
            return;
          }
        }
        setSession({ checked: true, authenticated: false });
      })
      .catch(() => {
        if (active) setSession({ checked: true, authenticated: false });
      });

    return () => {
      active = false;
    };
  }, [router]);

  return (
    <div className="landing-shell">
      <section className="landing-hero">
        <div className="landing-hero-badge">
          MITRE ATT&amp;CK v20.1 · RBAC &amp; HttpOnly Session Protected
        </div>
        <h1 className="landing-title">
          Secure GraphRAG Knowledge Intelligence System
        </h1>
        <p className="landing-subtitle">
          Investigate adversary TTPs, software, campaigns, and mitigations using typed multi-hop
          knowledge-graph traversal paired with atomic claim verification and strict access controls.
          Sign in or register an analyst account to open the investigation workbench.
        </p>

        <div className="landing-cta-row">
          {session.authenticated ? (
            <Link href="/dashboard" className="btn btn-primary landing-btn-lg">
              Open Threat Workbench ({session.username})
            </Link>
          ) : (
            <>
              <Link href="/login" className="btn btn-primary landing-btn-lg">
                Sign In to Workbench
              </Link>
              <Link href="/login?mode=register" className="btn btn-secondary landing-btn-lg">
                Create Analyst Account
              </Link>
            </>
          )}
          <Link href="/trust" className="btn btn-secondary landing-btn-lg">
            Security Architecture
          </Link>
        </div>

        <div className="landing-metrics-strip">
          <div className="landing-metric">
            <span className="landing-metric-value">1,827</span>
            <span className="landing-metric-label">ATT&amp;CK Entities</span>
          </div>
          <div className="landing-metric">
            <span className="landing-metric-value">20,957</span>
            <span className="landing-metric-label">Verified Graph Edges</span>
          </div>
          <div className="landing-metric">
            <span className="landing-metric-value">HttpOnly</span>
            <span className="landing-metric-label">Session Cookie Auth</span>
          </div>
          <div className="landing-metric">
            <span className="landing-metric-value">RBAC</span>
            <span className="landing-metric-label">Analyst &amp; Admin Roles</span>
          </div>
        </div>
      </section>

      <section className="landing-grid" aria-label="System Architecture Highlights">
        {CAPABILITIES.map((item) => (
          <article key={item.title} className="landing-feature-card">
            <div className="landing-feature-eyebrow">{item.eyebrow}</div>
            <h2 className="landing-feature-title">{item.title}</h2>
            <p className="landing-feature-body">{item.body}</p>
          </article>
        ))}
      </section>

      <section className="landing-access-card">
        <div>
          <h2 className="landing-access-title">Access Roles &amp; Workspace Permissions</h2>
          <p className="landing-access-copy">
            Anonymous API access to threat queries, saved cases, personal memory, and billing quotas is blocked (
            <code>401 Unauthorized</code>). Register locally as an <strong>analyst</strong> for Threat Workbench access,
            or authenticate with an <strong>admin</strong> account created via the backend CLI for telemetry and M1–M5
            evaluation audits.
          </p>
        </div>
        <div className="landing-access-links">
          <Link href="/about" className="landing-text-link">
            Methodology &amp; Dataset →
          </Link>
          <Link href="/privacy" className="landing-text-link">
            Privacy &amp; Session Policy →
          </Link>
          <Link href="/contact" className="landing-text-link">
            Support &amp; Disclosure →
          </Link>
        </div>
      </section>
    </div>
  );
}
