import React, { useState } from "react";
import { apiFetch } from "../api";
import { PageId, UserProfile } from "../types";

export function LandingPage({ onNavigate }: { onNavigate: (p: PageId) => void }) {
  return (
    <section aria-label="Landing">
      <div className="card">
        <h1>MCP Sentinel — Enterprise MCP Server Security Assessment Platform</h1>
        <p className="muted">
          Assess Model Context Protocol servers across source code, JSON-RPC 2.0 protocol schemas,
          AI prompt injection &amp; tool poisoning, permissions, authentication, supply chain, data privacy,
          and opt-in dynamic testing.
        </p>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: 14 }}>
          <button className="btn" onClick={() => onNavigate("login")}>Sign In</button>
          <button className="btn secondary" onClick={() => onNavigate("register")}>Create Account</button>
          <button className="btn secondary" onClick={() => onNavigate("api-docs")}>API Documentation</button>
        </div>
      </div>
      <div className="grid">
        <div className="stat-card">
          <div className="stat-label">Analysis Engines</div>
          <div className="stat-value">AST · AI · Protocol · OSV</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Report Formats</div>
          <div className="stat-value">SARIF · PDF · HTML · JSON · CSV</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Evidence Discipline</div>
          <div className="stat-value">No Fake Scores</div>
        </div>
      </div>
    </section>
  );
}

export function RegisterPage({
  onAuth,
}: {
  onAuth: (token: string, user: UserProfile) => void;
}) {
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("Default Organization");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const data = await apiFetch<{ access_token: string; user: UserProfile }>(
        "/api/v1/auth/register",
        null,
        {
          method: "POST",
          body: JSON.stringify({
            email,
            full_name: fullName,
            password,
            organization_name: orgName,
          }),
        }
      );
      onAuth(data.access_token, data.user);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card" style={{ maxWidth: 480 }}>
      <h2>Create Security Workspace Account</h2>
      {error && <div className="error-banner">{error}</div>}
      <form onSubmit={handleSubmit}>
        <label>Full Name<input required value={fullName} onChange={(e) => setFullName(e.target.value)} /></label>
        <label>Email<input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label>Organization<input value={orgName} onChange={(e) => setOrgName(e.target.value)} /></label>
        <label>Password (min 10 chars)<input required minLength={10} type="password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        <button className="btn" disabled={busy} type="submit">{busy ? "Creating..." : "Register"}</button>
      </form>
    </section>
  );
}

export function LoginPage({
  onAuth,
}: {
  onAuth: (token: string, user: UserProfile) => void;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const data = await apiFetch<{ access_token: string; user: UserProfile }>(
        "/api/v1/auth/login",
        null,
        { method: "POST", body: JSON.stringify({ email, password }) }
      );
      onAuth(data.access_token, data.user);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card" style={{ maxWidth: 440 }}>
      <h2>Sign In to MCP Sentinel</h2>
      {error && <div className="error-banner">{error}</div>}
      <form onSubmit={handleSubmit}>
        <label>Email<input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label>Password<input required type="password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        <button className="btn" disabled={busy} type="submit">{busy ? "Signing in..." : "Sign In"}</button>
      </form>
    </section>
  );
}

export function RepoConnectionPage({
  token,
  projects,
  onCreated,
}: {
  token: string | null;
  projects: Array<{ project_id: string; name: string; repo_url?: string }>;
  onCreated: () => void;
}) {
  const [name, setName] = useState("");
  const [repoUrl, setRepoUrl] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch("/api/v1/projects", token, {
        method: "POST",
        body: JSON.stringify({ name, repo_url: repoUrl || null, description: description || null }),
      });
      setName("");
      setRepoUrl("");
      setDescription("");
      onCreated();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section>
      <div className="card">
        <h2>Repository Connection &amp; Projects</h2>
        {error && <div className="error-banner">{error}</div>}
        <form onSubmit={submit}>
          <label>Project Name<input required value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label>GitHub URL (HTTPS)<input placeholder="https://github.com/owner/repo" value={repoUrl} onChange={(e) => setRepoUrl(e.target.value)} /></label>
          <label>Description<input value={description} onChange={(e) => setDescription(e.target.value)} /></label>
          <button className="btn" type="submit">Create Project</button>
        </form>
      </div>
      <div className="card">
        <h3>Connected Projects ({projects.length})</h3>
        {projects.length === 0 ? (
          <p className="muted">No projects created yet.</p>
        ) : (
          <table>
            <thead><tr><th>ID</th><th>Name</th><th>Repository</th></tr></thead>
            <tbody>
              {projects.map((p) => (
                <tr key={p.project_id}>
                  <td><code>{p.project_id}</code></td>
                  <td>{p.name}</td>
                  <td>{p.repo_url || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

export function AddServerPage({
  token,
  projects,
  servers,
  onCreated,
}: {
  token: string | null;
  projects: Array<{ project_id: string; name: string }>;
  servers: Array<{ server_id: string; name: string; source_type: string; target_locator: string; transport: string; monitoring_enabled: boolean }>;
  onCreated: () => void;
}) {
  const [projectId, setProjectId] = useState(projects[0]?.project_id || "");
  const [name, setName] = useState("");
  const [sourceType, setSourceType] = useState("local");
  const [locator, setLocator] = useState("");
  const [transport, setTransport] = useState("stdio");
  const [monitor, setMonitor] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch("/api/v1/servers", token, {
        method: "POST",
        body: JSON.stringify({
          project_id: projectId || projects[0]?.project_id,
          name,
          source_type: sourceType,
          target_locator: locator,
          transport,
          monitoring_enabled: monitor,
        }),
      });
      setName("");
      setLocator("");
      onCreated();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section>
      <div className="card">
        <h2>Register MCP Server</h2>
        {error && <div className="error-banner">{error}</div>}
        {projects.length === 0 ? (
          <p className="muted">Create a project under Repository Connection before registering an MCP server.</p>
        ) : (
          <form onSubmit={submit}>
            <label>Project
              <select value={projectId || projects[0]?.project_id} onChange={(e) => setProjectId(e.target.value)}>
                {projects.map((p) => <option key={p.project_id} value={p.project_id}>{p.name}</option>)}
              </select>
            </label>
            <label>Server Name<input required value={name} onChange={(e) => setName(e.target.value)} /></label>
            <label>Source Type
              <select value={sourceType} onChange={(e) => setSourceType(e.target.value)}>
                <option value="local">Local Directory</option>
                <option value="mcp_config">MCP Config JSON</option>
                <option value="github">GitHub HTTPS URL</option>
                <option value="endpoint">HTTP / Streamable Endpoint</option>
                <option value="stdio">STDIO Command</option>
              </select>
            </label>
            <label>Target Path / URL<input required value={locator} onChange={(e) => setLocator(e.target.value)} /></label>
            <label>Transport
              <select value={transport} onChange={(e) => setTransport(e.target.value)}>
                <option value="stdio">STDIO</option>
                <option value="streamable-http">Streamable HTTP</option>
                <option value="sse">Legacy SSE</option>
              </select>
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <input style={{ width: "auto", margin: 0 }} type="checkbox" checked={monitor} onChange={(e) => setMonitor(e.target.checked)} />
              Enable continuous tool-definition drift monitoring
            </label>
            <button className="btn" type="submit" style={{ marginTop: 10 }}>Register Server</button>
          </form>
        )}
      </div>
      <div className="card">
        <h3>Registered Servers ({servers.length})</h3>
        {servers.length === 0 ? (
          <p className="muted">No servers registered yet.</p>
        ) : (
          <table>
            <thead><tr><th>Name</th><th>Type</th><th>Target</th><th>Transport</th><th>Monitoring</th></tr></thead>
            <tbody>
              {servers.map((s) => (
                <tr key={s.server_id}>
                  <td>{s.name}</td>
                  <td><code>{s.source_type}</code></td>
                  <td><code>{s.target_locator}</code></td>
                  <td>{s.transport}</td>
                  <td>{s.monitoring_enabled ? "Active" : "Off"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
