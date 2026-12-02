export interface CategoryScore {
  category: string;
  score: number | null;
  assessed: boolean;
  findings_count: number;
  critical_count: number;
  high_count: number;
  rationale: string;
}

export interface UnavailableCheck {
  check: string;
  category?: string;
  status: string;
  reason: string;
}

export interface ScanScore {
  overall_score: number | null;
  letter_grade: string;
  insufficient_evidence: boolean;
  verdict: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  confidence: string;
  scan_coverage: number;
  assessed_checks: string[];
  unavailable_checks: UnavailableCheck[];
  category_scores: Record<string, CategoryScore>;
  explanation: string[];
}

export interface Finding {
  finding_id: string;
  scan_id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: string;
  category: string;
  affected_component?: string | null;
  affected_file?: string | null;
  line_start?: number | null;
  evidence?: string | null;
  attack_scenario?: string | null;
  impact?: string | null;
  remediation?: string | null;
  cwe?: string | null;
  cve?: string | null;
  cvss?: number | null;
  owasp?: string | null;
  verification_status: string;
  fingerprint?: string | null;
  patch_diff?: string | null;
  secure_example?: string | null;
}

export interface ToolPermission {
  tool_name: string;
  description?: string | null;
  source_file?: string | null;
  line_number?: number | null;
  capabilities: string[];
  risk_level: string;
  definition_sha256?: string | null;
  least_privilege_recommendations: string[];
}

export interface DependencyRecord {
  name: string;
  version?: string | null;
  ecosystem: string;
  source_file: string;
  license_name?: string | null;
  pinned: boolean;
  vulnerabilities: Record<string, unknown>[];
}

export interface DataFlowEdge {
  source: string;
  data_classification: string;
  sink: string;
  encrypted_in_transit?: boolean | null;
  evidence_file?: string | null;
  line_number?: number | null;
}

export interface ScanResult {
  scan_id: string;
  project_id?: string | null;
  server_id?: string | null;
  started_at: string;
  completed_at?: string | null;
  status: string;
  profile: string;
  discovery: {
    target_type: string;
    target_path: string;
    languages: string[];
    frameworks: string[];
    transports: string[];
    tools: ToolPermission[];
    resources: Record<string, unknown>[];
    prompts: Record<string, unknown>[];
    protocol_version?: string | null;
    files_scanned: number;
    source_accessible: boolean;
  };
  findings: Finding[];
  score: ScanScore;
  dependencies: DependencyRecord[];
  data_flows: DataFlowEdge[];
  permission_graph: Record<string, string[]>;
  tool_fingerprints: Record<string, string>;
  drift_alerts: Record<string, unknown>[];
  limitations: string[];
}

export interface UserProfile {
  user_id: string;
  org_id: string;
  email: string;
  full_name: string;
  role: string;
}

export type PageId =
  | "landing"
  | "register"
  | "login"
  | "dashboard"
  | "add-server"
  | "repo-connect"
  | "new-scan"
  | "scan-progress"
  | "security-overview"
  | "vulnerability-explorer"
  | "finding-details"
  | "tool-inventory"
  | "permission-analysis"
  | "ai-security"
  | "dependency-analysis"
  | "auth-analysis"
  | "data-flow"
  | "security-history"
  | "comparison"
  | "reports"
  | "notifications"
  | "settings"
  | "api-docs"
  | "administration";
