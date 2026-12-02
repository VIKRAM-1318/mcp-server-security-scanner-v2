import React, { useEffect, useState } from "react";
import { apiFetch } from "./api";
import {
  AddServerPage,
  LandingPage,
  LoginPage,
  RegisterPage,
  RepoConnectionPage,
} from "./components/AuthAndOnboardingPages";
import {
  AiSecurityPage,
  AuthAnalysisPage,
  DataFlowPage,
  DependencyAnalysisPage,
  PermissionAnalysisPage,
  ToolInventoryPage,
} from "./components/DeepAnalysisPages";
import {
  AdministrationPage,
  ApiDocsPage,
  ComparisonPage,
  NotificationsPage,
  ReportsPage,
  SecurityHistoryPage,
  SettingsPage,
} from "./components/OpsAndGovernancePages";
import {
  FindingDetailsPage,
  MainDashboardPage,
  NewScanPage,
  ScanProgressPage,
  SecurityOverviewPage,
  VulnerabilityExplorerPage,
} from "./components/ScanAndFindingsPages";
import { Finding, PageId, ScanResult, UserProfile } from "./types";

const NAV_GROUPS: Array<{ title: string; items: Array<{ id: PageId; label: string; auth?: boolean }> }> = [
  {
    title: "Access",
    items: [
      { id: "landing", label: "Landing" },
      { id: "login", label: "Login" },
      { id: "register", label: "Registration" },
    ],
  },
  {
    title: "Workspace",
    items: [
      { id: "dashboard", label: "Main Dashboard", auth: true },
      { id: "repo-connect", label: "Repository Connection", auth: true },
      { id: "add-server", label: "Add Server", auth: true },
      { id: "new-scan", label: "New Scan", auth: true },
      { id: "scan-progress", label: "Scan Progress", auth: true },
    ],
  },
  {
    title: "Security Analysis",
    items: [
      { id: "security-overview", label: "Security Overview", auth: true },
      { id: "vulnerability-explorer", label: "Vulnerability Explorer", auth: true },
      { id: "finding-details", label: "Finding Details", auth: true },
      { id: "tool-inventory", label: "MCP Tool Inventory", auth: true },
      { id: "permission-analysis", label: "Permission Analysis", auth: true },
      { id: "ai-security", label: "AI Security Analysis", auth: true },
      { id: "dependency-analysis", label: "Dependency Analysis", auth: true },
      { id: "auth-analysis", label: "Authentication Analysis", auth: true },
      { id: "data-flow", label: "Data Flow Analysis", auth: true },
    ],
  },
  {
    title: "Governance & Ops",
    items: [
      { id: "security-history", label: "Security History", auth: true },
      { id: "comparison", label: "Comparison Dashboard", auth: true },
      { id: "reports", label: "Reports", auth: true },
      { id: "notifications", label: "Notifications", auth: true },
      { id: "settings", label: "Settings", auth: true },
      { id: "api-docs", label: "API Documentation" },
      { id: "administration", label: "Administration", auth: true },
    ],
  },
];

export function App() {
  const [theme, setTheme] = useState<"dark" | "light">(
    () => (localStorage.getItem("mcps_theme") as "dark" | "light") || "dark"
  );
  const [token, setToken] = useState<string | null>(() => localStorage.getItem("mcps_token"));
  const [user, setUser] = useState<UserProfile | null>(null);
  const [page, setPage] = useState<PageId>(() => (localStorage.getItem("mcps_token") ? "dashboard" : "landing"));
  const [projects, setProjects] = useState<Array<{ project_id: string; name: string; repo_url?: string }>>([]);
  const [servers, setServers] = useState<Array<{ server_id: string; name: string; source_type: string; target_locator: string; transport: string; monitoring_enabled: boolean }>>([]);
  const [scans, setScans] = useState<Array<{ scan_id: string; verdict: string; overall_score: number | null; letter_grade: string; scan_coverage: number; started_at: string }>>([]);
  const [activeScan, setActiveScan] = useState<ScanResult | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("mcps_theme", theme);
  }, [theme]);

  async function refreshWorkspace(tok: string) {
    try {
      const me = await apiFetch<UserProfile>("/api/v1/auth/me", tok);
      setUser(me);
      const [p, s, sc] = await Promise.all([
        apiFetch<{ projects: typeof projects }>("/api/v1/projects", tok),
        apiFetch<{ servers: typeof servers }>("/api/v1/servers", tok),
        apiFetch<{ scans: typeof scans }>("/api/v1/scans", tok),
      ]);
      setProjects(p.projects);
      setServers(s.servers);
      setScans(sc.scans);
      if (sc.scans.length > 0 && !activeScan) {
        const full = await apiFetch<ScanResult>(`/api/v1/scans/${sc.scans[0].scan_id}`, tok);
        setActiveScan(full);
      }
    } catch {
      localStorage.removeItem("mcps_token");
      setToken(null);
      setUser(null);
    }
  }

  useEffect(() => {
    if (token) refreshWorkspace(token);
  }, [token]);

  function handleAuth(tok: string, u: UserProfile) {
    localStorage.setItem("mcps_token", tok);
    setToken(tok);
    setUser(u);
    setPage("dashboard");
  }

  async function selectScan(scanId: string) {
    if (!token) return;
    const full = await apiFetch<ScanResult>(`/api/v1/scans/${scanId}`, token);
    setActiveScan(full);
    setPage("security-overview");
  }

  return (
    <div className="layout">
      <aside className="sidebar" aria-label="Main Navigation">
        <div className="brand">MCP SENTINEL 2.0</div>
        {user && (
          <div className="muted" style={{ marginBottom: 8 }}>
            {user.full_name} (<code>{user.role}</code>)
          </div>
        )}
        {NAV_GROUPS.map((g) => (
          <div key={g.title}>
            <div className="nav-section">{g.title}</div>
            {g.items
              .filter((item) => !item.auth || Boolean(token))
              .map((item) => (
                <button
                  key={item.id}
                  className={`nav-btn ${page === item.id ? "active" : ""}`}
                  onClick={() => setPage(item.id)}
                >
                  {item.label}
                </button>
              ))}
          </div>
        ))}
        {token && (
          <button
            className="nav-btn"
            style={{ marginTop: 12 }}
            onClick={() => {
              localStorage.removeItem("mcps_token");
              setToken(null);
              setUser(null);
              setActiveScan(null);
              setPage("landing");
            }}
          >
            Sign Out
          </button>
        )}
      </aside>

      <main className="main">
        {page === "landing" && <LandingPage onNavigate={setPage} />}
        {page === "register" && <RegisterPage onAuth={handleAuth} />}
        {page === "login" && <LoginPage onAuth={handleAuth} />}
        {page === "dashboard" && (
          <MainDashboardPage scans={scans} activeScan={activeScan} onSelectScan={selectScan} onNavigate={setPage} />
        )}
        {page === "repo-connect" && (
          <RepoConnectionPage token={token} projects={projects} onCreated={() => token && refreshWorkspace(token)} />
        )}
        {page === "add-server" && (
          <AddServerPage token={token} projects={projects} servers={servers} onCreated={() => token && refreshWorkspace(token)} />
        )}
        {page === "new-scan" && (
          <NewScanPage
            token={token}
            onScanStartedOrDone={(res) => {
              if (res) {
                setActiveScan(res);
                setPage("security-overview");
              }
              if (token) refreshWorkspace(token);
            }}
          />
        )}
        {page === "scan-progress" && <ScanProgressPage scan={activeScan} />}
        {page === "security-overview" && <SecurityOverviewPage scan={activeScan} />}
        {page === "vulnerability-explorer" && (
          <VulnerabilityExplorerPage
            scan={activeScan}
            onSelectFinding={(f) => {
              setSelectedFinding(f);
              setPage("finding-details");
            }}
          />
        )}
        {page === "finding-details" && (
          <FindingDetailsPage
            finding={selectedFinding}
            token={token}
            onUpdated={() => activeScan && selectScan(activeScan.scan_id)}
          />
        )}
        {page === "tool-inventory" && <ToolInventoryPage scan={activeScan} />}
        {page === "permission-analysis" && <PermissionAnalysisPage scan={activeScan} />}
        {page === "ai-security" && <AiSecurityPage scan={activeScan} />}
        {page === "dependency-analysis" && <DependencyAnalysisPage scan={activeScan} />}
        {page === "auth-analysis" && <AuthAnalysisPage scan={activeScan} />}
        {page === "data-flow" && <DataFlowPage scan={activeScan} />}
        {page === "security-history" && <SecurityHistoryPage scans={scans} onSelectScan={selectScan} />}
        {page === "comparison" && <ComparisonPage token={token} scans={scans} />}
        {page === "reports" && <ReportsPage scan={activeScan} token={token} />}
        {page === "notifications" && <NotificationsPage token={token} />}
        {page === "settings" && (
          <SettingsPage token={token} theme={theme} onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))} />
        )}
        {page === "api-docs" && <ApiDocsPage />}
        {page === "administration" && <AdministrationPage token={token} user={user} />}
      </main>
    </div>
  );
}
export default App;
