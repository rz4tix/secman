import { useState, useEffect } from 'react';
import api from '../api/client';
import { useToast } from '../components/Toast';
import Pagination from '../components/Pagination';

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
  project_name: string;
  project_path_with_namespace: string;
}

interface Dependency {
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
  project_name: string;
  project_path: string;
}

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

export default function Findings() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [deps, setDeps] = useState<Dependency[]>([]);
  const [_loading, setLoading] = useState(true);
  const [projectFilter, setProjectFilter] = useState<string>('');
  const [projects, setProjects] = useState<{ id: number; name: string }[]>([]);
  const [activeTab, setActiveTab] = useState<'findings' | 'dependencies'>('findings');
  const [depFilter, setDepFilter] = useState({ risk_level: '', dependency_type: '', malicious_only: false });
  const { addToast } = useToast();

  // Pagination state
  const [fPage, setFPage] = useState(1);
  const [fTotal, setFTotal] = useState(0);
  const [fTotalPages, setFTotalPages] = useState(1);
  const [dPage, setDPage] = useState(1);
  const [dTotal, setDTotal] = useState(0);
  const [dTotalPages, setDTotalPages] = useState(1);
  const perPage = 25;
  // Track whether this is an initial load (full spinner) vs page change (keep content)
  const [initialLoading, setInitialLoading] = useState(true);

  const loadFindings = (isPageChange = false) => {
    if (!isPageChange) setLoading(true);
    const params = new URLSearchParams();
    if (projectFilter) params.set('project_id', projectFilter);
    params.set('page', String(fPage));
    params.set('per_page', String(perPage));
    api.get(`/findings?${params.toString()}`)
      .then(({ data }) => {
        // Backend returns flat array {success, data: [...]}
        const raw = data.data || data;
        if (Array.isArray(raw)) {
          setFindings(raw);
          setFTotal(raw.length);
          setFTotalPages(Math.ceil(raw.length / perPage) || 1);
        } else {
          setFindings(raw.items || []);
          setFTotal(raw.total || 0);
          setFTotalPages(raw.total_pages || 1);
        }
      })
      .catch(() => addToast('Failed to load findings', 'error'))
      .finally(() => { setLoading(false); setInitialLoading(false); });
  };

  const loadDependencies = (isPageChange = false) => {
    if (!isPageChange) setLoading(true);
    const params = new URLSearchParams();
    if (projectFilter) params.set('project_id', projectFilter);
    if (depFilter.risk_level) params.set('risk_level', depFilter.risk_level);
    if (depFilter.dependency_type) params.set('dependency_type', depFilter.dependency_type);
    if (depFilter.malicious_only) params.set('malicious_only', 'true');
    params.set('page', String(dPage));
    params.set('per_page', String(perPage));
    api.get(`/dependencies?${params.toString()}`)
      .then(({ data }) => {
        const raw = data.data || data;
        if (Array.isArray(raw)) {
          setDeps(raw);
          setDTotal(raw.length);
          setDTotalPages(Math.ceil(raw.length / perPage) || 1);
        } else {
          setDeps(raw.dependencies || raw.items || []);
          setDTotal(raw.total || 0);
          setDTotalPages(raw.total_pages || 1);
        }
      })
      .catch(() => {
        // Dependencies endpoint may not exist — silently show empty
        setDeps([]);
        setDTotal(0);
        setDTotalPages(1);
      })
      .finally(() => { setLoading(false); setInitialLoading(false); });
  };

  const loadProjects = () => {
    api.get('/projects')
      .then(({ data }) => {
        const list = (data.data || []).map((p: any) => ({ id: p.id, name: p.name }));
        setProjects(list);
      })
      .catch(() => {});
  };

  useEffect(() => { loadFindings(true); }, [fPage]);
  useEffect(() => { loadProjects(); }, []);
  useEffect(() => { loadFindings(); }, [projectFilter]);
  useEffect(() => { setFPage(1); }, [projectFilter]);
  useEffect(() => { loadDependencies(true); }, [projectFilter, depFilter, dPage]);
  useEffect(() => { setDPage(1); }, [projectFilter, depFilter]);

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

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1>Findings</h1>
          <p>Security vulnerabilities, secrets, and supply-chain risks across projects</p>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <select value={projectFilter} onChange={(e) => setProjectFilter(e.target.value)}
            style={{ padding: '7px 12px', borderRadius: 6, border: '1px solid var(--border)',
              background: 'var(--bg-card)', color: 'var(--text-primary)', fontSize: 13 }}>
            <option value="">All Projects</option>
            {projects.map((p) => (<option key={p.id} value={p.id}>{p.name}</option>))}
          </select>
          <button className="btn-secondary" onClick={() => (activeTab === 'findings' ? loadFindings : loadDependencies)()}>↻ Refresh</button>
        </div>
      </div>

      {/* Tabs */}
      <div style={{ display: 'flex', gap: 0, borderBottom: '1px solid var(--border)', marginBottom: 20 }}>
        {(['findings', 'dependencies'] as const).map(tab => (
          <button key={tab} onClick={() => { setActiveTab(tab); setLoading(true); }}
            style={{
              padding: '10px 20px', background: 'none', border: 'none',
              borderBottom: activeTab === tab ? '2px solid var(--accent)' : '2px solid transparent',
              color: activeTab === tab ? 'var(--accent)' : 'var(--text-secondary)',
              fontWeight: activeTab === tab ? 600 : 400, cursor: 'pointer', fontSize: 14,
              textTransform: 'capitalize',
            }}>
            {tab === 'findings' ? `🔍 Findings (${fTotal})` : `📦 Dependencies (${dTotal})`}
          </button>
        ))}
      </div>

      {/* Findings Tab */}
      {activeTab === 'findings' && (
        <>
          {initialLoading ? (
            <div className="page-loading"><div className="spinner" /><p>Loading findings...</p></div>
          ) : findings.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">🔍</div>
              <h3>No Findings Yet</h3>
              <p>Run a scan on your projects to discover vulnerabilities and secrets.</p>
            </div>
          ) : (
            <>
              <div className="table-container">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th><th>Title</th><th>Project</th>
                      <th className="hidden-md">Branch</th>
                      <th className="hidden-md">Type</th>
                      <th className="hidden-sm">File</th>
                      <th className="hidden-sm">Status</th>
                      <th className="hidden-md">Found</th>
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
                        <td>
                          <div className="cell-name">{f.project_name}</div>
                          <div className="cell-url">{f.project_path_with_namespace}</div>
                        </td>
                        <td className="hidden-md"><code style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>{f.branch || '—'}</code></td>
                        <td className="hidden-md"><span>{typeIcons[f.type] || '🔍'} {f.type.replace(/_/g, ' ')}</span></td>
                        <td className="hidden-sm" style={{ maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          <code style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>{f.file_path || '—'}</code>
                          {f.line_number && <span style={{ color: 'var(--text-secondary)', fontSize: 11 }}>:{f.line_number}</span>}
                        </td>
                        <td className="hidden-sm">
                          <span style={{
                            background: f.status === 'open' ? 'rgba(248,113,113,0.15)' : 'rgba(52,211,153,0.15)',
                            color: f.status === 'open' ? '#f87171' : '#34d399',
                            padding: '2px 8px', borderRadius: 12, fontSize: 11, fontWeight: 600, textTransform: 'uppercase'
                          }}>{f.status}</span>
                        </td>
                        <td className="hidden-md" style={{ fontSize: 12, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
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

      {/* Dependencies Tab */}
      {activeTab === 'dependencies' && (
        <>
          <div style={{ display: 'flex', gap: 8, marginBottom: 16, alignItems: 'center', flexWrap: 'wrap' }}>
            <select value={depFilter.risk_level} onChange={(e) => setDepFilter(f => ({ ...f, risk_level: e.target.value }))}
              style={{ padding: '6px 10px', borderRadius: 6, border: '1px solid var(--border)', background: 'var(--bg-card)', color: 'var(--text-primary)', fontSize: 12 }}>
              <option value="">All Risk Levels</option>
              <option value="critical">Critical</option><option value="high">High</option>
              <option value="medium">Medium</option><option value="low">Low</option>
            </select>
            <select value={depFilter.dependency_type} onChange={(e) => setDepFilter(f => ({ ...f, dependency_type: e.target.value }))}
              style={{ padding: '6px 10px', borderRadius: 6, border: '1px solid var(--border)', background: 'var(--bg-card)', color: 'var(--text-primary)', fontSize: 12 }}>
              <option value="">All Ecosystems</option>
              <option value="npm">npm</option><option value="pip">PyPI</option><option value="go">Go</option>
              <option value="rubygems">RubyGems</option><option value="maven">Maven</option>
              <option value="gradle">Gradle</option><option value="cargo">Cargo</option>
              <option value="composer">Composer</option><option value="nuget">NuGet</option>
            </select>
            <label style={{ display: 'flex', alignItems: 'center', gap: 4, fontSize: 12, cursor: 'pointer' }}>
              <input type="checkbox" checked={depFilter.malicious_only}
                onChange={(e) => setDepFilter(f => ({ ...f, malicious_only: e.target.checked }))} />
              ⚠️ Malicious only
            </label>
          </div>

          {initialLoading ? (
            <div className="page-loading"><div className="spinner" /><p>Loading dependencies...</p></div>
          ) : deps.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">📦</div>
              <h3>No Dependencies Found</h3>
              <p>Run a scan on your projects to detect external dependencies and supply-chain risks.</p>
            </div>
          ) : (
            <>
              <div className="table-container">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Risk</th><th>Package</th>
                      <th className="hidden-md">Ecosystem</th>
                      <th className="hidden-md">Version</th>
                      <th>Project</th>
                      <th className="hidden-sm">File</th>
                      <th className="hidden-sm">Reason</th>
                      <th className="hidden-md">Found</th>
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
                        <td className="hidden-md"><span>{ecosystemIcons[d.dependency_type] || '📦'} {d.dependency_type}</span></td>
                        <td className="hidden-md"><code style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>{d.version_specified || '—'}</code></td>
                        <td>
                          <div className="cell-name">{d.project_name}</div>
                          <div className="cell-url">{d.project_path}</div>
                        </td>
                        <td className="hidden-sm" style={{ maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          <code style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>{d.file_path}</code>
                          {d.line_number > 0 && <span style={{ color: 'var(--text-secondary)', fontSize: 11 }}>:{d.line_number}</span>}
                        </td>
                        <td className="hidden-sm" style={{ maxWidth: 250, fontSize: 12, color: 'var(--text-secondary)' }}>{d.risk_reason}</td>
                        <td className="hidden-md" style={{ fontSize: 12, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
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
    </div>
  );
}
