import React, { useState } from "react";
import { apiFetch } from "../api";
import { Finding, PageId, ScanResult } from "../types";

export function MainDashboardPage({
  scans,
  activeScan,
  onSelectScan,
  onNavigate,
}: {
  scans: Array<{ scan_id: string; verdict: string; overall_score: number | null; letter_grade: string; scan_coverage: number; started_at: string }>;
  activeScan: ScanResult | null;
  onSelectScan: (scanId: string) => void;
  onNavigate: (page: PageId) => void;
}) {
  return (
    <section>
      <div className="grid">
        <div className="stat-card">
          <div className="stat-label">Total Recorded Scans</div>
          <div className="stat-value">{scans.length}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Active Score</div>
          <div className="stat-value">
            {activeScan
              ? activeScan.score.overall_score !== null
                ? `${activeScan.score.overall_score}/100 (${activeScan.score.letter_grade})`
                : "INSUFFICIENT EVIDENCE"
              : "No scan selected"}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Verdict</div>
          <div className="stat-value">{activeScan ? activeScan.score.verdict : "—"}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Scan Coverage</div>
          <div className="stat-value">{activeScan ? `${activeScan.score.scan_coverage}%` : "—"}</div>
        </div>
      </div>

      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <h2>Recent Security Assessments</h2>
          <button className="btn" onClick={() => onNavigate("new-scan")}>New Scan</button>
        </div>
        {scans.length === 0 ? (
          <p className="muted">No scans executed yet. Submit a local path, GitHub repository, ZIP archive, or MCP config under New Scan.</p>
        ) : (
          <table>
            <thead><tr><th>Scan ID</th><th>Verdict</th><th>Score</th><th>Coverage</th><th>Started</th><th>Action</th></tr></thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.scan_id}>
                  <td><code>{s.scan_id}</code></td>
                  <td><strong>{s.verdict}</strong></td>
                  <td>{s.overall_score !== null ? `${s.overall_score} (${s.letter_grade})` : s.letter_grade}</td>
                  <td>{s.scan_coverage}%</td>
                  <td className="muted">{s.started_at}</td>
                  <td><button className="btn secondary" onClick={() => onSelectScan(s.scan_id)}>Open</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

export function NewScanPage({
  token,
  onScanStartedOrDone,
}: {
  token: string | null;
  onScanStartedOrDone: (result: ScanResult | null, scanId: string) => void;
}) {
  const [target, setTarget] = useState("");
  const [targetType, setTargetType] = useState("auto");
  const [profile, setProfile] = useState("standard");
  const [allowDynamic, setAllowDynamic] = useState(false);
  const [allowLocal, setAllowLocal] = useState(false);
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function runScan(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiFetch<ScanResult>("/api/v1/scans", token, {
        method: "POST",
        body: JSON.stringify({
          target,
          target_type: targetType,
          profile,
          allow_dynamic: allowDynamic,
          allow_local_targets: allowLocal,
        }),
      });
      onScanStartedOrDone(res, res.scan_id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runZipUpload(e: React.FormEvent) {
    e.preventDefault();
    if (!zipFile) return;
    setError(null);
    setBusy(true);
    try {
      const form = new FormData();
      form.append("file", zipFile);
      form.append("profile", profile);
      const res = await apiFetch<ScanResult>("/api/v1/scans/upload-zip", token, {
        method: "POST",
        body: form,
      });
      onScanStartedOrDone(res, res.scan_id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <div className="card">
        <h2>Start New Security Assessment</h2>
        {error && <div className="error-banner">{error}</div>}
        <form onSubmit={runScan}>
          <label>Target (Local Directory, MCP JSON Path, GitHub HTTPS URL, or HTTP Endpoint)
            <input required value={target} onChange={(e) => setTarget(e.target.value)} placeholder="examples/vulnerable_mcp_server" />
          </label>
          <label>Target Type
            <select value={targetType} onChange={(e) => setTargetType(e.target.value)}>
              <option value="auto">Auto-detect</option>
              <option value="local">Local Directory</option>
              <option value="mcp_config">MCP Config JSON</option>
              <option value="github">GitHub Repository</option>
              <option value="endpoint">HTTP / Streamable MCP Endpoint</option>
            </select>
          </label>
          <label>Scan Profile
            <select value={profile} onChange={(e) => setProfile(e.target.value)}>
              <option value="quick">Quick</option>
              <option value="standard">Standard</option>
              <option value="deep">Deep</option>
              <option value="dynamic">Dynamic</option>
            </select>
          </label>
          <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <input style={{ width: "auto", margin: 0 }} type="checkbox" checked={allowDynamic} onChange={(e) => setAllowDynamic(e.target.checked)} />
            Enable opt-in dynamic sandbox probing
          </label>
          <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <input style={{ width: "auto", margin: 0 }} type="checkbox" checked={allowLocal} onChange={(e) => setAllowLocal(e.target.checked)} />
            Allow loopback/local HTTP target URLs
          </label>
          <button className="btn" disabled={busy} type="submit" style={{ marginTop: 10 }}>
            {busy ? "Running Assessment..." : "Execute Assessment"}
          </button>
        </form>
      </div>

      <div className="card">
        <h3>Or Upload ZIP Archive</h3>
        <form onSubmit={runZipUpload}>
          <input type="file" accept=".zip" onChange={(e) => setZipFile(e.target.files?.[0] || null)} />
          <button className="btn secondary" disabled={busy || !zipFile} type="submit">Scan ZIP Archive</button>
        </form>
      </div>
    </section>
  );
}

export function ScanProgressPage({ scan }: { scan: ScanResult | null }) {
  if (!scan) return <div className="card"><p className="muted">No active scan loaded.</p></div>;
  return (
    <section className="card">
      <h2>Scan Execution Progress — <code>{scan.scan_id}</code></h2>
      <p>Status: <strong>{scan.status.toUpperCase()}</strong> | Files Scanned: {scan.discovery.files_scanned} | Coverage: {scan.score.scan_coverage}%</p>
      <h3>Assessed Modules</h3>
      <ul>
        {scan.score.assessed_checks.map((c) => <li key={c}><code>{c}</code> — Assessed</li>)}
      </ul>
      {scan.score.unavailable_checks.length > 0 && (
        <>
          <h3>Checks Not Assessed</h3>
          <ul>
            {scan.score.unavailable_checks.map((u) => (
              <li key={u.check}><code>{u.check}</code> [{u.status}] — {u.reason}</li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

export function SecurityOverviewPage({ scan }: { scan: ScanResult | null }) {
  if (!scan) return <div className="card"><p className="muted">Select or run a scan to view category security scores.</p></div>;
  return (
    <section>
      <div className="card">
        <h2>Security Overview — <code>{scan.scan_id}</code></h2>
        <p className="muted">{scan.score.explanation.join(" ")}</p>
      </div>
      <div className="grid">
        {Object.entries(scan.score.category_scores).map(([name, c]) => (
          <div className="stat-card" key={name}>
            <div className="stat-label">{name.replace("_", " ")}</div>
            <div className="stat-value">{c.score !== null ? `${c.score}/100` : "N/A"}</div>
            <div className="bar-track"><div className="bar-fill" style={{ width: `${c.score ?? 0}%` }} /></div>
            <p className="muted" style={{ marginTop: 6 }}>{c.rationale}</p>
          </div>
        ))}
      </div>
    </section>
  );
}

export function VulnerabilityExplorerPage({
  scan,
  onSelectFinding,
}: {
  scan: ScanResult | null;
  onSelectFinding: (f: Finding) => void;
}) {
  const [sevFilter, setSevFilter] = useState("all");
  if (!scan) return <div className="card"><p className="muted">No scan loaded.</p></div>;

  const filtered = scan.findings.filter((f) => sevFilter === "all" || f.severity === sevFilter);

  return (
    <section className="card">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
        <h2>Vulnerability Explorer ({filtered.length})</h2>
        <select style={{ width: 180 }} value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
      </div>
      {filtered.length === 0 ? (
        <p className="muted">No findings match the selected filter.</p>
      ) : (
        <table>
          <thead><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Location</th><th>Status</th><th>Detail</th></tr></thead>
          <tbody>
            {filtered.map((f) => (
              <tr key={f.finding_id}>
                <td><span className={`badge ${f.severity}`}>{f.severity}</span></td>
                <td><code>{f.rule_id}</code></td>
                <td>{f.title}</td>
                <td className="muted">{f.affected_file || f.affected_component || "—"}{f.line_start ? `:${f.line_start}` : ""}</td>
                <td>{f.verification_status}</td>
                <td><button className="btn secondary" onClick={() => onSelectFinding(f)}>Inspect</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function FindingDetailsPage({
  finding,
  token,
  onUpdated,
}: {
  finding: Finding | null;
  token: string | null;
  onUpdated: () => void;
}) {
  const [reason, setReason] = useState("");
  const [retestPath, setRetestPath] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!finding) return <div className="card"><p className="muted">Select a finding from Vulnerability Explorer.</p></div>;

  async function markException(decision: "false_positive" | "accepted_risk") {
    setError(null);
    setMsg(null);
    try {
      await apiFetch(`/api/v1/findings/${finding!.finding_id}/exception`, token, {
        method: "POST",
        body: JSON.stringify({ decision, reason }),
      });
      setMsg(`Updated status to ${decision}.`);
      onUpdated();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function retest() {
    setError(null);
    setMsg(null);
    try {
      const r = await apiFetch<{ message: string }>(`/api/v1/findings/${finding!.finding_id}/retest`, token, {
        method: "POST",
        body: JSON.stringify({ target_path: retestPath }),
      });
      setMsg(r.message);
      onUpdated();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section className="card">
      <span className={`badge ${finding.severity}`}>{finding.severity}</span>
      <h2 style={{ marginTop: 8 }}>{finding.title}</h2>
      <p className="muted">
        Rule: <code>{finding.rule_id}</code> | Status: <strong>{finding.verification_status}</strong> |
        Confidence: {finding.confidence} | CWE: {finding.cwe || "—"} | CVSS: {finding.cvss ?? "—"}
      </p>
      {error && <div className="error-banner">{error}</div>}
      {msg && <div className="card" style={{ borderColor: "var(--ok)" }}>{msg}</div>}
      <p>{finding.description}</p>
      {finding.evidence && <><h4>Evidence</h4><pre>{finding.evidence}</pre></>}
      {finding.attack_scenario && <><h4>Attack Scenario</h4><p>{finding.attack_scenario}</p></>}
      {finding.remediation && <><h4>Remediation</h4><p>{finding.remediation}</p></>}
      {finding.patch_diff && <><h4>Suggested Unified Patch</h4><pre>{finding.patch_diff}</pre></>}
      {finding.secure_example && <><h4>Secure Pattern</h4><pre>{finding.secure_example}</pre></>}

      <hr style={{ borderColor: "var(--border)", margin: "16px 0" }} />
      <h4>Verification &amp; Risk Acceptance</h4>
      <label>Exception / False-Positive Justification
        <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Explain why risk is accepted or false positive..." />
      </label>
      <div style={{ display: "flex", gap: 8, marginBottom: 14 }}>
        <button className="btn secondary" disabled={reason.length < 5} onClick={() => markException("false_positive")}>Mark False Positive</button>
        <button className="btn secondary" disabled={reason.length < 5} onClick={() => markException("accepted_risk")}>Accept Risk</button>
      </div>
      <label>Retest Target Local Path
        <input value={retestPath} onChange={(e) => setRetestPath(e.target.value)} placeholder="Path to patched repository directory" />
      </label>
      <button className="btn" disabled={!retestPath} onClick={retest}>Run Live Retest Verification</button>
    </section>
  );
}
