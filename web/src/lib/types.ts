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

export interface Dependency {
  id: number;
  project_id: number;
  file_path: string;
  line_number: number;
  dependency_name: string;
  dependency_type: string;
  version_specified: string;
  risk_level: string;
  risk_reason: string;
  is_malicious: boolean;
  known_malicious_match: string;
  created_at: string;
  project_name: string;
  project_web_url: string;
  branch: string;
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
