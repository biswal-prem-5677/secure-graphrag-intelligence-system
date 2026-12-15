"use client";

import AuthGuard from "@/components/AuthGuard";
import { useState, useEffect } from "react";

interface EvalResult {
  metric: string;
  score: number;
  status: string;
  detail: string;
}

function QualityContent() {
  const [results, setResults] = useState<EvalResult[]>([]);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/v1/admin/evaluations", { credentials: "include" })
      .then(async (r) => {
        if (!r.ok) {
          setAuthError(
            r.status === 401 || r.status === 403
              ? "Administrator session required to view committed evaluation results."
              : `Unable to load evaluation summary (HTTP ${r.status}).`
          );
          return null;
        }
        return r.json();
      })
      .then((data) => {
        if (Array.isArray(data)) setResults(data);
      })
      .catch(() => setAuthError("Unable to reach backend evaluations API."))
      .finally(() => setLoading(false));
  }, []);

  const runEval = async () => {
    setRunning(true);
    setAuthError(null);
    try {
      const res = await fetch("/api/v1/admin/evaluations/run", {
        method: "POST",
        credentials: "include",
      });
      if (!res.ok) {
        setAuthError(
          res.status === 401 || res.status === 403
            ? "Administrator session required to refresh evaluation results."
            : `Evaluation refresh failed (HTTP ${res.status}).`
        );
        return;
      }
      const data = await res.json();
      if (Array.isArray(data)) setResults(data);
    } catch {
      setAuthError("Unable to reach backend evaluations API.");
    } finally {
      setRunning(false);
    }
  };

  const formatScore = (metric: string, score: number) => {
    if (score === 0 && metric.toLowerCase().includes("cost")) return "$0.00";
    if (metric.toLowerCase().includes("latency")) return `${score.toFixed(1)} ms`;
    if (metric.toLowerCase().includes("calibration") || metric.toLowerCase().includes("brier")) return score.toFixed(4);
    if (score > 0 && score <= 1) return `${(score * 100).toFixed(1)}%`;
    return score > 0 ? String(score) : "—";
  };

  const statusTag = (s: string) => {
    switch (s) {
      case "PASS":
        return <span className="tag tag-green">PASS</span>;
      case "FAIL":
        return <span className="tag tag-red">FAIL</span>;
      case "WARN":
        return <span className="tag tag-yellow">WARN</span>;
      default:
        return <span className="tag" style={{ background: "#f1f5f9", color: "#94a3b8" }}>{s}</span>;
    }
  };

  return (
    <>
      <div className="page-header">
        <h2>AI Quality Evaluation</h2>
        <p>M1–M5 metrics loaded directly from committed evaluation/results/ artifacts</p>
      </div>

      <div className="page-body">
        <div style={{ marginBottom: 20, display: "flex", gap: 12 }}>
          <button className="btn btn-primary" onClick={runEval} disabled={running}>
            {running ? (
              <>
                <span className="spinner" /> Refreshing Evaluation Summary…
              </>
            ) : (
              "Refresh Evaluation Summary"
            )}
          </button>
        </div>

        {authError && (
          <div style={{ padding: "10px 14px", background: "#fef2f2", color: "#991b1b", borderRadius: 6, marginBottom: 16, fontSize: "0.875rem" }}>
            {authError}
          </div>
        )}

        {loading ? (
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <span className="spinner" /> Loading evaluation results…
          </div>
        ) : (
          <div className="card">
            <table>
              <thead>
                <tr>
                  <th>Metric</th>
                  <th>Score</th>
                  <th>Status</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {results.length === 0 ? (
                  <tr>
                    <td colSpan={4} style={{ color: "var(--color-text-muted)", textAlign: "center", padding: 20 }}>
                      No evaluation metrics loaded. Sign in as an administrator to inspect committed benchmark outputs.
                    </td>
                  </tr>
                ) : (
                  results.map((r, i) => (
                    <tr key={i}>
                      <td style={{ fontWeight: 600 }}>{r.metric}</td>
                      <td>
                        <span style={{ fontWeight: 700, color: "var(--color-accent)" }}>
                          {formatScore(r.metric, r.score)}
                        </span>
                      </td>
                      <td>{statusTag(r.status)}</td>
                      <td style={{ color: "var(--color-text-muted)", fontSize: 13 }}>
                        {r.detail}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        <div className="alert alert-info" style={{ marginTop: 24, maxWidth: 640 }}>
          <div>
            <strong>Note:</strong> Evaluation metrics are computed using the configured LLM
            provider. When using <code>LLM_PROVIDER=mock</code>, faithfulness and calibration reflect
            deterministic mock pipeline checks and are <em>NOT</em> live-LLM comparisons. Switch to a live
            provider (Gemini, Groq, OpenAI, or Ollama) to measure real-model accuracy.
          </div>
        </div>
      </div>
    </>
  );
}

export default function QualityPage() {
  return (
    <AuthGuard requiredRole="admin">
      <QualityContent />
    </AuthGuard>
  );
}
