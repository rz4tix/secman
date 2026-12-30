export interface Page<T> {
  total: number;
  page: number;
  per_page: number;
  total_pages: number;
  items: T[];
}

/** The dependency list names its rows differently from every other list. */
export interface DependencyPage extends Omit<Page<never>, 'items'> {
  dependencies: Dependency[];
}

export interface Project {
  id: number;
  name: string;
  path_with_namespace: string;
  web_url: string;
  default_branch: string;
  description?: string;
  scan_status: string;
  last_scanned_at?: string | null;
  open_findings: number;
  /** Open findings that are critical or high. */
  severe_findings: number;
}

export interface Branch {
  name: string;
  default: boolean;
  scan_status: string;
  last_scanned_at?: string | null;
  open_findings: number;
}

export interface Finding {
  id: number;
  project_id: number;
  type: string;
  severity: string;
  title: string;
  description: string;
  file_path?: string;
  line_number?: number;
  branch?: string;
  status: string;
  created_at: string;
  project_name: string;
  project_web_url: string;
}

/** A report that a package is malicious. */
export interface Advisory {
  id: string;
  summary?: string;
  /** False when it is not known whether the report covers the version in use. */
  confirmed: boolean;
}

export interface Dependency {
  id: number;
  project_id: number;
  branch: string;
  ecosystem: string;
  name: string;
  /** The version or source as written in the file. */
  spec: string;
  /** The exact version, when it is known. */
  version: string;
  source_type: string;
  source_url: string;
  extra_sources: string[];
  file_path: string;
  line_number: number;
  direct: boolean;
  scope: string;
  severity: string;
  category: string;
  reason: string;
  /** The allow or deny rule that decided, or 0. */
  rule_id: number;
  advisories: Advisory[];
  project_name: string;
  project_web_url: string;
}

export interface PolicyRule {
  id: number;
  action: 'allow' | 'deny';
  /** Empty means every ecosystem. */
  ecosystem: string;
  match_type: string;
  value: string;
  /** Empty means every version. */
  version: string;
  /** 0 means every project. */
  project_id: number;
  project_name?: string;
  reason: string;
  created_by: string;
  expires_at: string | null;
  enabled: boolean;
  created_at: string;
}

export interface InternalPackage {
  id: number;
  ecosystem: string;
  pattern: string;
  note: string;
  created_by: string;
  created_at: string;
}

export interface Policy {
  mode: 'monitor' | 'strict';
  rules: PolicyRule[];
  internal_packages: InternalPackage[];
}

export interface AuditEntry {
  id: number;
  username: string;
  action: string;
  detail: string;
  created_at: string;
}

export interface ExternalSource {
  id: number;
  project_id: number;
  branch: string;
  file_path: string;
  line_number: number;
  source_url: string;
  owner: string;
  source_type: string;
  risk_level: string;
  risk_reason: string;
  created_at: string;
  project_name: string;
  project_web_url: string;
}

export interface AllowedHost {
  id: number;
  host: string;
  label: string;
  created_at: string;
}

export interface ScanJob {
  id: number;
  project_id: number;
  branch?: string;
  scan_type: string;
  status: string;
  /** What a finished scan could tell: completed, partial and so on. */
  outcome?: string;
  /** The commit the scan read. */
  commit_sha?: string;
  completed_at?: string | null;
  error_message?: string;
  created_at: string;
}

export interface Stats {
  total_users: number;
  total_groups: number;
  total_projects: number;
  total_findings: number;
  total_dependencies: number;
  malicious_dependencies: number;
  scan_jobs_running: number;
  scan_jobs_queued: number;
  open_findings_by_severity: Record<string, number>;
}
