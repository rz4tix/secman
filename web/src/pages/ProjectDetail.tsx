import { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import api from '../api/client';
import { useToast } from '../components/Toast';
import { useAuth } from '../contexts/AuthContext';
import Pagination from '../components/Pagination';

interface Project {
  id: number;
  name: string;
  path_with_namespace: string;
  web_url: string;
  default_branch: string;
  description: string;
  scan_status: string;
  last_scanned_at: string | null;
}

interface BranchInfo {
  name: string;
  default: boolean;
  scan_status: string;
  last_scanned_at: string | null;
}

interface Finding {
  id: number;
  project_id: number;
  type: string;
  severity: string;
  title: string;
  description: string;
  file_path: string;
  line_number: number | null;
  branch: string;
  status: string;
  created_at: string;
}

interface ScanJob {
  id: number;
  project_id: number;
  branch: string;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  error_message: string;
  created_at: string;
  project_name: string;
}

interface DependencyFinding {
  id: number;
  project_id: number;
  scan_job_id: number;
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
}

const statusBadge = (status: string) => {
  const colors: Record<string, { bg: string; fg: string }> = {
    completed: { bg: 'rgba(52,211,153,0.15)', fg: '#34d399' },
    scanning: { bg: 'rgba(79,140,255,0.15)', fg: '#60a5fa' },
    pending: { bg: 'rgba(251,191,36,0.15)', fg: '#fbbf24' },
    failed: { bg: 'rgba(248,113,113,0.15)', fg: '#f87171' },
    skipped: { bg: 'rgba(90,95,117,0.2)', fg: '#9096ad' },
    cancelled: { bg: 'rgba(160,120,200,0.15)', fg: '#a078c8' },
  };
  const c = colors[status] || { bg: 'rgba(90,95,117,0.2)', fg: '#9096ad' };
  return (
    <span style={{
      background: c.bg, color: c.fg, padding: '3px 10px', borderRadius: 20,
      fontSize: 11, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.3px'
    }}>
      {status}
    </span>
  );
};

const severityColors: Record<string, { bg: string; fg: string }> = {
  critical: { bg: 'rgba(239,68,68,0.2)', fg: '#ef4444' },
  high: { bg: 'rgba(248,113,113,0.15)', fg: '#f87171' },
  medium: { bg: 'rgba(251,191,36,0.15)', fg: '#fbbf24' },
  low: { bg: 'rgba(90,95,117,0.2)', fg: '#9096ad' },
};

const riskColors: Record<string, { bg: string; fg: string }> = {
  critical: { bg: 'rgba(185,28,28,0.25)', fg: '#dc2626' },
  high: { bg: 'rgba(239,68,68,0.2)', fg: '#ef4444' },
  medium: { bg: 'rgba(251,191,36,0.15)', fg: '#fbbf24' },
  low: { bg: 'rgba(90,95,117,0.2)', fg: '#9096ad' },
};

const severityBadge = (sev: string) => {
  const c = severityColors[sev] || severityColors.low;
  return (
    <span style={{
      background: c.bg, color: c.fg, padding: '2px 8px', borderRadius: 12,
      fontSize: 11, fontWeight: 600, textTransform: 'uppercase'
    }}>
      {sev}
    </span>
  );
};

const riskBadge = (level: string) => {
  const c = riskColors[level] || riskColors.low;
  return (
    <span style={{
      background: c.bg, color: c.fg, padding: '2px 8px', borderRadius: 12,
      fontSize: 11, fontWeight: 600, textTransform: 'uppercase'
    }}>
      {level}
    </span>
  );
};

const typeIcons: Record<string, string> = {
  vulnerable_dependency: '📦',
  hardcoded_secret: '🔑',
  missing_encryption: '🔒',
  misconfiguration: '⚙️',
};

const ecosystemIcons: Record<string, string> = {
  npm: '⬡', pip: '🐍', go: '🔷', rubygems: '💎',
  maven: '☕', gradle: '🏗️', cargo: '🦀', composer: '🐘', nuget: '🔷',
};

const perPage = 20;

export default function ProjectDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { addToast } = useToast();
  const isAdmin = useAuth().user?.role === 'admin';

  const [project, setProject] = useState<Project | null>(null);
  const [branches, setBranches] = useState<BranchInfo[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [deps, setDeps] = useState<DependencyFinding[]>([]);
  const [scanJobs, setScanJobs] = useState<ScanJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [activeTab, setActiveTab] = useState<'findings' | 'dependencies' | 'branches' | 'history'>('findings');

  // Pagination state
  const [fPage, setFPage] = useState(1);
  const [fTotal, setFTotal] = useState(0);
  const [fTotalPages, setFTotalPages] = useState(1);
  const [dPage, setDPage] = useState(1);
  const [dTotal, setDTotal] = useState(0);
  const [dTotalPages, setDTotalPages] = useState(1);
  const [hPage, setHPage] = useState(1);
  const [hTotal, setHTotal] = useState(0);
  const [hTotalPages, setHTotalPages] = useState(1);
  const [summary, setSummary] = useState<string | null>(null);
  const [summarizing, setSummarizing] = useState(false);
  const [cancellingJobs, setCancellingJobs] = useState<Set<number>>(new Set());

  const loadProject = async () => {
    if (!id) return;
    setLoading(true);
    const results = await Promise.allSettled([
      api.get(`/projects/${id}`),
      api.get(`/projects/${id}/branches`),
      api.get(`/projects/${id}/findings?page=${fPage}&per_page=${perPage}`),
      api.get(`/dependencies?project_id=${id}&page=${dPage}&per_page=${perPage}`),
      api.get(`/scan-jobs?page=${hPage}&per_page=${perPage}`),
    ]);

    // Project — must succeed
    if (results[0].status === 'rejected') {
      addToast('Failed to load project details', 'error');
      setLoading(false);
      return;
    }
    const projRes = results[0].value;
    setProject(projRes.data?.data || projRes.data);

    // Branches
    if (results[1].status === 'fulfilled') {
      const branchesData = results[1].value.data?.data || results[1].value.data || [];
      setBranches(Array.isArray(branchesData) ? branchesData : []);
    }

    // Findings
    if (results[2].status === 'fulfilled') {
      const fd = results[2].value.data?.data || results[2].value.data;
      if (Array.isArray(fd)) {
        setFindings(fd);
        setFTotal(fd.length);
        setFTotalPages(Math.ceil(fd.length / perPage) || 1);
      } else {
        setFindings(fd.items || []);
        setFTotal(fd.total || 0);
        setFTotalPages(fd.total_pages || 1);
      }
    }

    // Dependencies (may 404)
    if (results[3].status === 'fulfilled') {
      const dd = results[3].value.data?.data || results[3].value.data;
      if (Array.isArray(dd)) {
        setDeps(dd);
        setDTotal(dd.length);
        setDTotalPages(Math.ceil(dd.length / perPage) || 1);
      } else {
        setDeps(dd.dependencies || dd.items || []);
        setDTotal(dd.total || 0);
        setDTotalPages(dd.total_pages || 1);
      }
    } else {
      setDeps([]);
      setDTotal(0);
      setDTotalPages(1);
    }

    // Scan jobs
    if (results[4].status === 'fulfilled') {
      const jd = results[4].value.data?.data || results[4].value.data;
      const allJobs: ScanJob[] = jd.items || jd || [];
      setScanJobs(allJobs.filter((j: ScanJob) => j.project_id === Number(id)));
      setHTotal(jd.total || 0);
      setHTotalPages(jd.total_pages || 1);
    }

    setLoading(false);
  };

  const generateSummary = async () => {
    if (!id) return;
    setSummarizing(true);
    setSummary(null);
    try {
      const { data } = await api.post(`/projects/${id}/llm-summary`);
      const result = data?.data || data;
      setSummary(result?.summary || 'No summary returned.');
    } catch (err: any) {
      const errMsg = err?.response?.data?.error || 'Failed to generate summary';
      addToast(errMsg, 'error');
      setSummary('Error: ' + errMsg);
    } finally {
      setSummarizing(false);
    }
  };

  const cancelScanJob = async (jobId: number) => {
    setCancellingJobs((prev) => new Set(prev).add(jobId));
    try {
      const { data } = await api.post(`/scan-jobs/${jobId}/cancel`);
      const msg = data?.message || 'Job cancelled';
      addToast(msg, 'success');
      // Reload after a short delay
      setTimeout(loadProject, 500);
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to cancel job', 'error');
    } finally {
      setCancellingJobs((prev) => {
        const next = new Set(prev);
        next.delete(jobId);
        return next;
      });
    }
  };

  useEffect(() => { loadProject(); }, [id, fPage, dPage, hPage]);

  const triggerScan = async () => {
    if (!id) return;
    setScanning(true);
    try {
      const { data } = await api.post(`/projects/${id}/scan`);
      const msg = (data?.data || data)?.message || 'Scan queued';
      addToast(msg, 'success');
      // Reload after a short delay
      setTimeout(loadProject, 1500);
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to start scan', 'error');
    } finally {
      setScanning(false);
    }
  };

  if (loading && !project) {
    return (
      <div className="page-loading">
        <div className="spinner" />
        <p>Loading project details...</p>
      </div>
    );
  }

  if (!project) {
    return (
      <div className="page">
        <div className="empty-state">
          <div className="empty-icon">📦</div>
          <h3>Project Not Found</h3>
          <p>The requested project could not be found.</p>
          <button className="btn-primary" onClick={() => navigate('/projects')}>Back to Projects</button>
        </div>
      </div>
    );
  }

  // No client-side slicing needed — server already paginates findings, deps, and history

  const branchFindings = (branch: string) => findings.filter(f => f.branch === branch);
  const openFindings = findings.filter(f => f.status === 'open');

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <button
            onClick={() => navigate('/projects')}
            style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer', fontSize: 13, marginBottom: 8, padding: 0 }}
          >← Back to Projects</button>
          <h1 style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            {project.name}
            {statusBadge(project.scan_status)}
          </h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
            {project.path_with_namespace}
            {project.default_branch && <span> — default branch: <code>{project.default_branch}</code></span>}
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {project.web_url && (
            <a href={project.web_url} target="_blank" rel="noopener noreferrer"
              className="btn-secondary" style={{ textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: 4 }}>
              ↗ Open in GitLab
            </a>
          )}
          {isAdmin && (
            <>
              <button className="btn-primary" onClick={triggerScan} disabled={scanning}>
                {scanning ? '⟳ Scanning...' : '🔍 Scan All Branches'}
              </button>
              <button className="btn-secondary" onClick={generateSummary} disabled={summarizing}>
                {summarizing ? '⟳ Summarizing...' : '🤖 LLM Summary'}
              </button>
            </>
          )}
          <button className="btn-secondary" onClick={loadProject}>↻ Refresh</button>
        </div>
      </div>

      {/* Summary cards */}
      <div className="stats-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', marginBottom: 24 }}>
        <div className="stat-card" style={{ '--accent': '#60a5fa' } as React.CSSProperties}>
          <div className="stat-icon">🌿</div>
          <div className="stat-value">{branches.length}</div>
          <div className="stat-label">Branches</div>
        </div>
        <div className="stat-card" style={{ '--accent': '#f87171' } as React.CSSProperties}>
          <div className="stat-icon">🔍</div>
          <div className="stat-value">{openFindings.length}</div>
          <div className="stat-label">Open Findings</div>
        </div>
        <div className="stat-card" style={{ '--accent': '#fbbf24' } as React.CSSProperties}>
          <div className="stat-icon">📦</div>
          <div className="stat-value">{dTotal}</div>
          <div className="stat-label">Dependencies</div>
        </div>
        <div className="stat-card" style={{ '--accent': '#34d399' } as React.CSSProperties}>
          <div className="stat-icon">✅</div>
          <div className="stat-value">{hTotal}</div>
          <div className="stat-label">Scans Done</div>
        </div>
      </div>

      {/* LLM Summary */}
      {summary && (
        <div style={{
          background: 'linear-gradient(135deg, rgba(79,140,255,0.1), rgba(139,92,246,0.1))',
          border: '1px solid rgba(79,140,255,0.25)', borderRadius: 12, padding: '16px 20px',
          marginBottom: 20, position: 'relative'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
            <span style={{ fontSize: 18 }}>🤖</span>
            <span style={{ fontWeight: 600, fontSize: 14, color: 'var(--accent)' }}>LLM Supply-Chain Summary</span>
            <button onClick={() => setSummary(null)}
              style={{ marginLeft: 'auto', background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer', fontSize: 16 }}
            >✕</button>
          </div>
          <div style={{ fontSize: 13, lineHeight: 1.6, color: 'var(--text-primary)', whiteSpace: 'pre-wrap' }}>
            {summary}
          </div>
        </div>
      )}

      {/* Tabs */}
      <div style={{ display: 'flex', gap: 0, borderBottom: '1px solid var(--border)', marginBottom: 20 }}>
        {(['findings', 'dependencies', 'branches', 'history'] as const).map(tab => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            style={{
              padding: '10px 20px', background: 'none', border: 'none',
              borderBottom: activeTab === tab ? '2px solid var(--accent)' : '2px solid transparent',
              color: activeTab === tab ? 'var(--accent)' : 'var(--text-secondary)',
              fontWeight: activeTab === tab ? 600 : 400, cursor: 'pointer', fontSize: 14,
              textTransform: 'capitalize',
            }}
          >
            {tab === 'findings' && `🔍 Findings (${fTotal})`}
            {tab === 'dependencies' && `📦 Dependencies (${dTotal})`}
            {tab === 'branches' && `🌿 Branches (${branches.length})`}
            {tab === 'history' && `📋 Scan History`}
          </button>
        ))}
      </div>

      {/* Tab: Findings */}
      {activeTab === 'findings' && (
        <>
          {loading && findings.length === 0 ? (
            <div className="page-loading"><div className="spinner" /><p>Loading findings...</p></div>
          ) : findings.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">🔍</div>
              <h3>No Findings Yet</h3>
              <p>{isAdmin
                ? <>Click <strong>Scan All Branches</strong> to scan this project for vulnerabilities.</>
                : 'Findings appear here after an administrator scans this project.'}</p>
            </div>
          ) : (
            <>
              <div className="table-container">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th><th>Title</th><th>Branch</th>
                      <th>Type</th><th>File</th><th>Status</th><th>Found</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((f) => (
                      <tr key={f.id}>
                        <td>{severityBadge(f.severity)}</td>
                        <td>
                          <div className="cell-name">{f.title}</div>
                          <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 2 }}>
                            {f.description?.substring(0, 100)}
                          </div>
                        </td>
                        <td><code style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>{f.branch || '—'}</code></td>
                        <td><span>{typeIcons[f.type] || '🔍'} {f.type.replace(/_/g, ' ')}</span></td>
                        <td style={{ maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          <code style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>{f.file_path || '—'}</code>
                          {f.line_number && <span style={{ color: 'var(--text-secondary)', fontSize: 11 }}>:{f.line_number}</span>}
                        </td>
                        <td>
                          <span style={{
                            background: f.status === 'open' ? 'rgba(248,113,113,0.15)' : 'rgba(52,211,153,0.15)',
                            color: f.status === 'open' ? '#f87171' : '#34d399',
                            padding: '2px 8px', borderRadius: 12, fontSize: 11, fontWeight: 600, textTransform: 'uppercase'
                          }}>{f.status}</span>
                        </td>
                        <td style={{ fontSize: 12, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                          {new Date(f.created_at).toLocaleDateString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pagination
                page={fPage}
                totalPages={fTotalPages}
                total={fTotal}
                perPage={perPage}
                onPageChange={setFPage}
              />
            </>
          )}
        </>
      )}

      {/* Tab: Dependencies */}
      {activeTab === 'dependencies' && (
        <>
          {loading && deps.length === 0 ? (
            <div className="page-loading"><div className="spinner" /><p>Loading dependencies...</p></div>
          ) : deps.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">📦</div>
              <h3>No Dependencies Found</h3>
              <p>Run a scan to detect external dependencies and supply-chain risks in this project.</p>
            </div>
          ) : (
            <>
              <div className="table-container">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Risk</th><th>Package</th><th>Type</th><th>Version</th>
                      <th>File</th><th>Reason</th><th>Found</th>
                    </tr>
                  </thead>
                  <tbody>
                    {deps.map((d) => (
                      <tr key={d.id}>
                        <td>
                          <span style={{ display: 'flex', gap: 4, alignItems: 'center' }}>
                            {riskBadge(d.risk_level)}
                            {d.is_malicious && <span title="Known malicious package">☠️</span>}
                          </span>
                        </td>
                        <td>
                          <div className="cell-name" style={{ fontFamily: 'var(--mono)', fontSize: 13 }}>{d.dependency_name}</div>
                          {d.known_malicious_match && d.is_malicious && (
                            <div style={{ fontSize: 11, color: '#f87171', marginTop: 2 }}>Matched: {d.known_malicious_match}</div>
                          )}
                        </td>
                        <td><span>{ecosystemIcons[d.dependency_type] || '📦'} {d.dependency_type}</span></td>
                        <td><code style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>{d.version_specified || '—'}</code></td>
                        <td style={{ maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          <code style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>{d.file_path}</code>
                          {d.line_number > 0 && <span style={{ color: 'var(--text-secondary)', fontSize: 11 }}>:{d.line_number}</span>}
                        </td>
                        <td style={{ maxWidth: 250, fontSize: 12, color: 'var(--text-secondary)' }}>{d.risk_reason}</td>
                        <td style={{ fontSize: 12, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                          {new Date(d.created_at).toLocaleDateString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pagination
                page={dPage}
                totalPages={dTotalPages}
                total={dTotal}
                perPage={perPage}
                onPageChange={setDPage}
              />
            </>
          )}
        </>
      )}

      {/* Tab: Branches */}
      {activeTab === 'branches' && (
        <>
          {branches.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">🌿</div>
              <h3>No Branches Found</h3>
              <p>No branches could be loaded from GitLab for this project.</p>
            </div>
          ) : (
            <div className="table-container">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Branch</th><th>Default</th><th>Scan Status</th>
                    <th>Last Scanned</th><th>Findings</th>
                  </tr>
                </thead>
                <tbody>
                  {branches.map((b) => {
                    const bFindings = branchFindings(b.name);
                    const openCount = bFindings.filter(f => f.status === 'open').length;
                    return (
                      <tr key={b.name}>
                        <td><code style={{ fontSize: 13, fontFamily: 'var(--mono)' }}>{b.name}</code></td>
                        <td>{b.default ? <span style={{ color: '#34d399' }}>★ Default</span> : '—'}</td>
                        <td>{statusBadge(b.scan_status)}</td>
                        <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                          {b.last_scanned_at ? new Date(b.last_scanned_at).toLocaleString() : 'Never'}
                        </td>
                        <td>
                          <span style={{
                            background: openCount > 0 ? 'rgba(248,113,113,0.15)' : 'rgba(52,211,153,0.15)',
                            color: openCount > 0 ? '#f87171' : '#34d399',
                            padding: '2px 8px', borderRadius: 12, fontSize: 11, fontWeight: 600
                          }}>
                            {openCount} open / {bFindings.length} total
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {/* Tab: Scan History */}
      {activeTab === 'history' && (
        <>
          {loading && scanJobs.length === 0 ? (
            <div className="page-loading"><div className="spinner" /><p>Loading scan history...</p></div>
          ) : scanJobs.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">📋</div>
              <h3>No Scan History</h3>
              <p>Run a scan to see history here.</p>
            </div>
          ) : (
            <>
              <div className="table-container">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>ID</th><th>Branch</th><th>Status</th>
                      <th>Started</th><th>Completed</th><th>Error</th><th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanJobs.map((j) => (
                      <tr key={j.id}>
                        <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>#{j.id}</td>
                        <td><code style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>{j.branch || '—'}</code></td>
                        <td>{statusBadge(j.status)}</td>
                        <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                          {j.started_at ? new Date(j.started_at).toLocaleString() : '—'}
                        </td>
                        <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                          {j.completed_at ? new Date(j.completed_at).toLocaleString() : '—'}
                        </td>
                        <td title={j.error_message} style={{ fontSize: 12, color: '#f87171', maxWidth: 250, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                          {j.error_message || '—'}
                        </td>
                        <td>
                          {isAdmin && (j.status === 'pending' || j.status === 'scanning') && (
                            <button
                              className="btn-sm"
                              onClick={() => cancelScanJob(j.id)}
                              disabled={cancellingJobs.has(j.id)}
                              style={{
                                background: 'rgba(160,120,200,0.15)', color: '#a078c8',
                                border: '1px solid rgba(160,120,200,0.3)'
                              }}
                            >
                              {cancellingJobs.has(j.id) ? '...' : 'Cancel'}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pagination
                page={hPage}
                totalPages={hTotalPages}
                total={hTotal}
                perPage={perPage}
                onPageChange={setHPage}
              />
            </>
          )}
        </>
      )}
    </div>
  );
}
