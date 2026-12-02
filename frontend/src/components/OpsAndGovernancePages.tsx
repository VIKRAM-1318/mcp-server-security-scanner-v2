import React, { useEffect, useState } from "react";
import { apiFetch } from "../api";
import { ScanResult, UserProfile } from "../types";

export function SecurityHistoryPage({
  scans,
  onSelectScan,
}: {
  scans: Array<{ scan_id: string; verdict: string; overall_score: number | null; letter_grade: string; started_at: string }>;
  onSelectScan: (scanId: string) => void;
}) {
  return (
    <section className="card">
      <h2>Security Score History</h2>
      {scans.length === 0 ? (
        <p className="muted">No historical scans yet.</p>
      ) : (
        <table>
          <thead><tr><th>Scan</th><th>Verdict</th><th>Score</th><th>Timestamp</th><th></th></tr></thead>
          <tbody>
            {scans.map((s) => (
              <tr key={s.scan_id}>
                <td><code>{s.scan_id}</code></td>
                <td>{s.verdict}</td>
                <td>{s.overall_score !== null ? `${s.overall_score} (${s.letter_grade})` : s.letter_grade}</td>
                <td className="muted">{s.started_at}</td>
                <td><button className="btn secondary" onClick={() => onSelectScan(s.scan_id)}>View</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function ComparisonPage({
  token,
  scans,
}: {
  token: string | null;
  scans: Array<{ scan_id: string; started_at: string }>;
}) {
  const [baseId, setBaseId] = useState(scans[1]?.scan_id || scans[0]?.scan_id || "");
  const [curId, setCurId] = useState(scans[0]?.scan_id || "");
  const [diff, setDiff] = useState<{
    baseline_score: number | null;
    current_score: number | null;
    new_findings: Array<{ rule_id: string; title: string; severity: string }>;
    fixed_findings: Array<{ rule_id: string; title: string; severity: string }>;
    persistent_count: number;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function runCompare() {
    setError(null);
    try {
      const res = await apiFetch<typeof diff>(
        `/api/v1/scans/compare?baseline_id=${encodeURIComponent(baseId)}&current_id=${encodeURIComponent(curId)}`,
        token
      );
      setDiff(res);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section className="card">
      <h2>Scan Comparison Dashboard</h2>
      {error && <div className="error-banner">{error}</div>}
      {scans.length < 2 ? (
        <p className="muted">Run at least 2 scans to compare remediation progress across commits.</p>
      ) : (
        <>
          <div className="grid">
            <label>Baseline Scan
              <select value={baseId} onChange={(e) => setBaseId(e.target.value)}>
                {scans.map((s) => <option key={s.scan_id} value={s.scan_id}>{s.scan_id}</option>)}
              </select>
            </label>
            <label>Current Scan
              <select value={curId} onChange={(e) => setCurId(e.target.value)}>
                {scans.map((s) => <option key={s.scan_id} value={s.scan_id}>{s.scan_id}</option>)}
              </select>
            </label>
          </div>
          <button className="btn" onClick={runCompare}>Compare Scans</button>
          {diff && (
            <div style={{ marginTop: 16 }}>
              <p>Score Delta: {diff.baseline_score ?? "N/A"} → {diff.current_score ?? "N/A"} | Persistent: {diff.persistent_count}</p>
              <h4>Fixed Findings ({diff.fixed_findings.length})</h4>
              <ul>{diff.fixed_findings.map((f, i) => <li key={i}>{f.rule_id}: {f.title}</li>)}</ul>
              <h4>New Findings ({diff.new_findings.length})</h4>
              <ul>{diff.new_findings.map((f, i) => <li key={i}>[{f.severity}] {f.rule_id}: {f.title}</li>)}</ul>
            </div>
          )}
        </>
      )}
    </section>
  );
}

export function ReportsPage({ scan, token }: { scan: ScanResult | null; token: string | null }) {
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  if (!scan) return <div className="card"><p className="muted">Select a scan to download reports.</p></div>;

  async function downloadFmt(fmt: string) {
    setStatusMsg(null);
    const resp = await fetch(`/api/v1/scans/${scan!.scan_id}/report?fmt=${fmt}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!resp.ok) {
      setStatusMsg(`Download failed: HTTP ${resp.status}`);
      return;
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${scan!.scan_id}.${fmt === "sarif" ? "sarif.json" : fmt}`;
    a.click();
    URL.revokeObjectURL(url);
    setStatusMsg(`Exported ${fmt.toUpperCase()} report.`);
  }

  return (
    <section className="card">
      <h2>Export Assessment Reports — <code>{scan.scan_id}</code></h2>
      {statusMsg && <p>{statusMsg}</p>}
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        {["pdf", "html", "sarif", "json", "csv"].map((f) => (
          <button key={f} className="btn" onClick={() => downloadFmt(f)}>Download {f.toUpperCase()}</button>
        ))}
      </div>
    </section>
  );
}

export function NotificationsPage({ token }: { token: string | null }) {
  const [alerts, setAlerts] = useState<Array<{ alert_id: string; alert_type: string; severity: string; message: string; created_at: string }>>([]);
  useEffect(() => {
    if (!token) return;
    apiFetch<{ alerts: typeof alerts }>("/api/v1/alerts", token).then((d) => setAlerts(d.alerts)).catch(() => {});
  }, [token]);
  return (
    <section className="card">
      <h2>Monitoring Alerts &amp; Notifications ({alerts.length})</h2>
      {alerts.length === 0 ? (
        <p className="muted">No active drift or vulnerability alerts.</p>
      ) : (
        <table>
          <thead><tr><th>Severity</th><th>Type</th><th>Message</th><th>Timestamp</th></tr></thead>
          <tbody>
            {alerts.map((a) => (
              <tr key={a.alert_id}>
                <td><span className={`badge ${a.severity}`}>{a.severity}</span></td>
                <td><code>{a.alert_type}</code></td>
                <td>{a.message}</td>
                <td className="muted">{a.created_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function SettingsPage({
  token,
  theme,
  onToggleTheme,
}: {
  token: string | null;
  theme: "dark" | "light";
  onToggleTheme: () => void;
}) {
  const [keyName, setKeyName] = useState("");
  const [issuedKey, setIssuedKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function issueKey(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const res = await apiFetch<{ api_key: string }>("/api/v1/api-keys", token, {
        method: "POST",
        body: JSON.stringify({ name: keyName }),
      });
      setIssuedKey(res.api_key);
      setKeyName("");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section className="card">
      <h2>Workspace Settings &amp; API Keys</h2>
      <div style={{ marginBottom: 16 }}>
        <strong>Color Theme:</strong> {theme.toUpperCase()}{" "}
        <button className="btn secondary" style={{ marginLeft: 8 }} onClick={onToggleTheme}>
          Switch to {theme === "dark" ? "Light" : "Dark"} Mode
        </button>
      </div>
      {error && <div className="error-banner">{error}</div>}
      {issuedKey && (
        <div className="card" style={{ borderColor: "var(--ok)" }}>
          Copy your API key now (never shown again): <code>{issuedKey}</code>
        </div>
      )}
      <form onSubmit={issueKey}>
        <label>New CI/CD API Key Label
          <input required value={keyName} onChange={(e) => setKeyName(e.target.value)} placeholder="github-actions-ci" />
        </label>
        <button className="btn" type="submit">Generate Scoped API Key</button>
      </form>
    </section>
  );
}

export function ApiDocsPage() {
  return (
    <section className="card">
      <h2>API Documentation</h2>
      <p className="muted">Interactive OpenAPI/Swagger specification is served directly by FastAPI when running the backend server.</p>
      <p><a href="/api/docs" target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>Open /api/docs (Swagger UI)</a></p>
      <pre>{`POST /api/v1/auth/login\nPOST /api/v1/scans\nPOST /api/v1/scans/upload-zip\nGET  /api/v1/scans/{scan_id}\nGET  /api/v1/scans/{scan_id}/report?fmt=sarif|pdf|html|json|csv\nGET  /api/v1/scans/{scan_id}/sbom\nPOST /api/v1/findings/{finding_id}/retest`}</pre>
    </section>
  );
}

export function AdministrationPage({ token, user }: { token: string | null; user: UserProfile | null }) {
  const [users, setUsers] = useState<UserProfile[]>([]);
  const [logs, setLogs] = useState<Array<{ log_id: string; action: string; resource_type: string; created_at: string }>>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!token || user?.role !== "admin") return;
    apiFetch<{ users: UserProfile[] }>("/api/v1/admin/users", token)
      .then((d) => setUsers(d.users))
      .catch((e: Error) => setError(e.message));
    apiFetch<{ audit_logs: typeof logs }>("/api/v1/admin/audit-logs", token)
      .then((d) => setLogs(d.audit_logs))
      .catch(() => {});
  }, [token, user]);

  if (user?.role !== "admin") {
    return <div className="card"><p className="muted">Administrator role required for organization user management and audit logs.</p></div>;
  }

  return (
    <section>
      {error && <div className="error-banner">{error}</div>}
      <div className="card">
        <h2>Organization Users ({users.length})</h2>
        <table>
          <thead><tr><th>Name</th><th>Email</th><th>Role</th></tr></thead>
          <tbody>
            {users.map((u) => <tr key={u.user_id}><td>{u.full_name}</td><td>{u.email}</td><td><code>{u.role}</code></td></tr>)}
          </tbody>
        </table>
      </div>
      <div className="card">
        <h3>Audit Log ({logs.length})</h3>
        <table>
          <thead><tr><th>Action</th><th>Resource</th><th>Timestamp</th></tr></thead>
          <tbody>
            {logs.slice(0, 25).map((l) => <tr key={l.log_id}><td><code>{l.action}</code></td><td>{l.resource_type}</td><td className="muted">{l.created_at}</td></tr>)}
          </tbody>
        </table>
      </div>
    </section>
  );
}
