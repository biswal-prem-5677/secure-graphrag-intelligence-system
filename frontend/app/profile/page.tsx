"use client";

import AuthGuard from "@/components/AuthGuard";
import { useState, useEffect } from "react";

function ProfileContent() {
  const [profile, setProfile] = useState<{
    username: string;
    role: string;
    created_at: string;
    email: string;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([
      fetch("/api/v1/auth/me", { credentials: "include", cache: "no-store" }),
      fetch("/api/v1/profile", { credentials: "include", cache: "no-store" }),
    ])
      .then(async ([meRes, profRes]) => {
        if (!meRes.ok) {
          throw new Error("Authenticated session unavailable.");
        }
        const meData = await meRes.json();
        const data = profRes.ok ? await profRes.json() : null;
        setProfile({
          username: meData.username,
          role: meData.role || "analyst",
          created_at: data?.created_at || "",
          email: data?.email || meData?.email || "",
        });
      })
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : "Unable to load profile.");
      })
      .finally(() => setLoading(false));
  }, []);

  return (
    <>
      <div className="page-header">
        <h2>Profile</h2>
        <p>Manage your account information</p>
      </div>

      <div className="page-body">
        {loading ? (
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <span className="spinner" /> Loading…
          </div>
        ) : error ? (
          <div className="alert alert-info">{error}</div>
        ) : (
          <div className="card" style={{ maxWidth: 560 }}>
            <div className="form-group">
              <label className="form-label">Username</label>
              <input
                className="form-input"
                value={profile?.username || ""}
                readOnly
              />
            </div>
            <div className="form-group">
              <label className="form-label">Role</label>
              <div>
                <span className="tag tag-teal">{profile?.role?.toUpperCase()}</span>
              </div>
            </div>
            <div className="form-group">
              <label className="form-label">Email</label>
              <input
                className="form-input"
                placeholder="Not set"
                value={profile?.email || ""}
                readOnly
              />
            </div>
            <div className="form-group">
              <label className="form-label">Account Created</label>
              <input
                className="form-input"
                value={
                  profile?.created_at
                    ? new Date(profile.created_at).toLocaleDateString()
                    : ""
                }
                readOnly
              />
            </div>
          </div>
        )}
      </div>
    </>
  );
}

export default function ProfilePage() {
  return (
    <AuthGuard>
      <ProfileContent />
    </AuthGuard>
  );
}
