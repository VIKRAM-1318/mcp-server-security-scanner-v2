import React from "react";
import { ScanResult } from "../types";

export function ToolInventoryPage({ scan }: { scan: ScanResult | null }) {
  if (!scan) return <div className="card"><p className="muted">No scan loaded.</p></div>;
  return (
    <section className="card">
      <h2>MCP Tool, Resource &amp; Prompt Inventory</h2>
      <p className="muted">Protocol: {scan.discovery.protocol_version || "Static discovery"} | Transports: {scan.discovery.transports.join(", ") || "None"}</p>
      {scan.discovery.tools.length === 0 ? (
        <p className="muted">Zero MCP tools discovered in scanned target.</p>
      ) : (
        <table>
          <thead><tr><th>Tool</th><th>Risk</th><th>Capabilities</th><th>SHA-256 Fingerprint</th><th>Source</th></tr></thead>
          <tbody>
            {scan.discovery.tools.map((t, i) => (
              <tr key={`${t.tool_name}-${i}`}>
                <td><strong>{t.tool_name}</strong><br /><span className="muted">{t.description || "No description"}</span></td>
                <td><span className={`badge ${t.risk_level}`}>{t.risk_level}</span></td>
                <td>{t.capabilities.join(", ") || "read-only / benign"}</td>
                <td><code>{t.definition_sha256 ? t.definition_sha256.slice(0, 14) + "..." : "—"}</code></td>
                <td className="muted">{t.source_file || "—"}{t.line_number ? `:${t.line_number}` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function PermissionAnalysisPage({ scan }: { scan: ScanResult | null }) {
  if (!scan) return <div className="card"><p className="muted">No scan loaded.</p></div>;
  return (
    <section className="card">
      <h2>Permission Matrix &amp; Tool Dependency Graph</h2>
      {Object.keys(scan.permission_graph).length === 0 ? (
        <p className="muted">No capability edges discovered.</p>
      ) : (
        <table>
          <thead><tr><th>Tool</th><th>Granted Capabilities / Egress Paths</th><th>Least-Privilege Guidance</th></tr></thead>
          <tbody>
            {scan.discovery.tools.map((t, i) => (
              <tr key={`${t.tool_name}-${i}`}>
                <td><code>{t.tool_name}</code></td>
                <td>{(scan.permission_graph[t.tool_name] || []).join(", ") || "None"}</td>
                <td className="muted">{t.least_privilege_recommendations.join(" | ") || "Minimal capabilities detected."}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function AiSecurityPage({ scan }: { scan: ScanResult | null }) {
  if (!scan) return <div className="card"><p className="muted">No scan loaded.</p></div>;
  const aiFindings = scan.findings.filter((f) => f.category === "ai_security");
  return (
    <section className="card">
      <h2>AI Security Analysis ({aiFindings.length})</h2>
      {aiFindings.length === 0 ? (
        <p className="muted">No prompt injection, tool poisoning, shadowing, or exfiltration-chain findings detected.</p>
      ) : (
        <ul>
          {aiFindings.map((f) => (
            <li key={f.finding_id} style={{ marginBottom: 12 }}>
              <span className={`badge ${f.severity}`}>{f.severity}</span> <strong>{f.title}</strong> ({f.verification_status})
              <div className="muted">{f.description}</div>
              {f.evidence && <code>{f.evidence}</code>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function DependencyAnalysisPage({ scan }: { scan: ScanResult | null }) {
  if (!scan) return <div className="card"><p className="muted">No scan loaded.</p></div>;
  return (
    <section className="card">
      <h2>Dependency &amp; Supply Chain Inventory ({scan.dependencies.length})</h2>
      {scan.dependencies.length === 0 ? (
        <p className="muted">No package manifests found in scanned target.</p>
      ) : (
        <table>
          <thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Pinned</th><th>Advisories</th><th>Manifest</th></tr></thead>
          <tbody>
            {scan.dependencies.map((d, i) => (
              <tr key={`${d.name}-${i}`}>
                <td><strong>{d.name}</strong></td>
                <td><code>{d.version || "unbounded"}</code></td>
                <td>{d.ecosystem}</td>
                <td>{d.pinned ? "Yes" : "No"}</td>
                <td>{d.vulnerabilities.length > 0 ? d.vulnerabilities.map((v) => String(v.id)).join(", ") : "0 matched"}</td>
                <td className="muted">{d.source_file}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function AuthAnalysisPage({ scan }: { scan: ScanResult | null }) {
  if (!scan) return <div className="card"><p className="muted">No scan loaded.</p></div>;
  const authFindings = scan.findings.filter((f) => f.category === "authentication" || f.category === "authorization");
  return (
    <section className="card">
      <h2>Authentication &amp; Authorization Analysis ({authFindings.length})</h2>
      {authFindings.length === 0 ? (
        <p className="muted">No authentication or authorization issues flagged across assessed code/configs.</p>
      ) : (
        <ul>
          {authFindings.map((f) => (
            <li key={f.finding_id} style={{ marginBottom: 10 }}>
              <span className={`badge ${f.severity}`}>{f.severity}</span> <strong>{f.title}</strong> — {f.verification_status}
              <div className="muted">{f.remediation}</div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function DataFlowPage({ scan }: { scan: ScanResult | null }) {
  if (!scan) return <div className="card"><p className="muted">No scan loaded.</p></div>;
  return (
    <section className="card">
      <h2>Data Privacy &amp; Flow Summary ({scan.data_flows.length})</h2>
      {scan.data_flows.length === 0 ? (
        <p className="muted">No PII fields or outbound network data-flow edges detected.</p>
      ) : (
        <table>
          <thead><tr><th>Source</th><th>Classification</th><th>Sink</th><th>Encrypted</th><th>Location</th></tr></thead>
          <tbody>
            {scan.data_flows.map((e, i) => (
              <tr key={i}>
                <td><code>{e.source}</code></td>
                <td>{e.data_classification}</td>
                <td><code>{e.sink}</code></td>
                <td>{e.encrypted_in_transit === null || e.encrypted_in_transit === undefined ? "—" : e.encrypted_in_transit ? "HTTPS" : "Plaintext HTTP"}</td>
                <td className="muted">{e.evidence_file || "—"}{e.line_number ? `:${e.line_number}` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
