import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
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
  scan_status: string;
  last_scanned_at: string | null;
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

export default function Projects() {
  const navigate = useNavigate();
  const isAdmin = useAuth().user?.role === 'admin';
  const [projects, setProjects] = useState<Project[]>([]);
  const [_loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState<Set<number>>(new Set());
  const [syncing, setSyncing] = useState(false);
  const [scanningAll, setScanningAll] = useState(false);
  const [cancelling, setCancelling] = useState<Set<number>>(new Set());
  const [error, setError] = useState<string | null>(null);
  const { addToast } = useToast();

  // Pagination (client-side: backend returns all projects flat)
  const perPage = 25;
  const [page, setPage] = useState(1);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  // All projects stored for client-side pagination
  const [allProjects, setAllProjects] = useState<Project[]>([]);
  const [initialLoading, setInitialLoading] = useState(true);

  const load = (isPageChange = false) => {
    if (!isPageChange) setLoading(true);
    setError(null);
    api.get('/projects')
      .then(({ data }) => {
        const raw: Project[] = data.data || data || [];
        setAllProjects(raw);
        setTotal(raw.length);
        setTotalPages(Math.ceil(raw.length / perPage) || 1);
        // Slice for current page
        const start = (page - 1) * perPage;
        setProjects(raw.slice(start, start + perPage));
      })
      .catch(() => addToast('Failed to load projects', 'error'))
      .finally(() => { setLoading(false); setInitialLoading(false); });
  };

  // When page changes, just slice from allProjects (no API call needed)
  useEffect(() => {
    const start = (page - 1) * perPage;
    setProjects(allProjects.slice(start, start + perPage));
  }, [page]);

  useEffect(() => { load(); }, []);

  const triggerScan = async (projectId: number) => {
    setScanning((prev) => new Set(prev).add(projectId));
    try {
      const { data } = await api.post(`/projects/${projectId}/scan`);
      const msg = (data?.data || data)?.message || 'Scan queued';
      addToast(msg, 'success');
      load();
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to start scan', 'error');
    } finally {
      setScanning((prev) => {
        const next = new Set(prev);
        next.delete(projectId);
        return next;
      });
    }
  };

  const triggerScanAll = async () => {
    setScanningAll(true);
    try {
      const { data } = await api.post('/projects/scan-all');
      const result = data?.data || data;
      const msg = result?.message || 'Scan all queued';
      addToast(msg, 'success');
      load();
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to start scan-all', 'error');
    } finally {
      setScanningAll(false);
    }
  };

  const cancelScan = async (projectId: number) => {
    setCancelling((prev) => new Set(prev).add(projectId));
    try {
      // Cancel all pending/scanning jobs for this project
      await api.post(`/scan-jobs/cancel-all`);
      addToast('Scan cancelled', 'success');
      load();
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to cancel scan', 'error');
    } finally {
      setCancelling((prev) => {
        const next = new Set(prev);
        next.delete(projectId);
        return next;
      });
    }
  };

  const syncProjects = async () => {
    setSyncing(true);
    setError(null);
    try {
      const { data } = await api.post('/projects/sync');
      const result = data?.data || {};
      const msg = result.message || 'Sync completed';
      const details = `Groups: ${result.groups_created ?? result.groups_found ?? '?'}, Projects: ${result.projects_created ?? result.projects_found ?? '?'}`;
      addToast(`${msg} — ${details}`, 'success');
      load();
    } catch (err: any) {
      const errMsg = err?.response?.data?.error || 'Failed to sync projects';
      addToast(errMsg, 'error');
      setError(errMsg);
    } finally {
      setSyncing(false);
    }
  };

  if (initialLoading) {
    return (
      <div className="page-loading">
        <div className="spinner" />
        <p>Loading projects...</p>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1>Projects</h1>
          <p>Discovered GitLab projects and their scan status</p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {isAdmin && (
            <>
              <button className="btn-secondary" onClick={syncProjects} disabled={syncing}>
                {syncing ? '⟳ Syncing...' : '⟳ Sync Projects'}
              </button>

              <button className="btn-primary" onClick={triggerScanAll} disabled={scanningAll}>
                {scanningAll ? '⟳ Scanning All...' : '🔍 Scan All'}
              </button>
            </>
          )}

          <button className="btn-secondary" onClick={() => load()}>↻ Refresh</button>
        </div>
      </div>

      {error && (
        <div style={{
          background: 'rgba(248,113,113,0.12)', border: '1px solid rgba(248,113,113,0.3)',
          borderRadius: 8, padding: '12px 16px', marginBottom: 20,
          color: '#f87171', fontSize: 13, display: 'flex', alignItems: 'center', gap: 10
        }}>
          <span style={{ fontSize: 18 }}>⚠️</span>
          <span>{error}</span>
          <button
            onClick={() => setError(null)}
            style={{ marginLeft: 'auto', background: 'none', border: 'none', color: '#f87171', cursor: 'pointer', fontSize: 16, padding: '0 4px' }}
          >✕</button>
        </div>
      )}

      {projects.length === 0 ? (
        <div className="empty-state">
          <div className="empty-icon">📦</div>
          <h3>No Projects Yet</h3>
          {isAdmin ? (
            <>
              <p>Click <strong>Sync Projects</strong> above to pull projects from your connected GitLab instance, or add a GitLab connection first.</p>
              <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 8 }}>
                💡 Make sure your GitLab connection is configured in <strong>Settings → GitLab Connections</strong>.
              </p>
              <button className="btn-primary" onClick={syncProjects} disabled={syncing}>
                {syncing ? 'Syncing...' : 'Sync Projects Now'}
              </button>
            </>
          ) : (
            <p>You see a project once an administrator gives you access to it.</p>
          )}
        </div>
      ) : (
        <>
          <div className="project-summary" style={{ marginBottom: 16, fontSize: 13, color: 'var(--text-secondary)' }}>
            {total} project{total !== 1 ? 's' : ''} (showing {projects.length}) —{' '}
            {projects.filter(p => p.scan_status === 'completed').length} completed,
            {' '}{projects.filter(p => p.scan_status === 'scanning' || p.scan_status === 'pending').length} in progress,
            {' '}{projects.filter(p => p.scan_status === 'failed').length} failed
            {isAdmin && projects.some(p => p.scan_status === 'scanning' || p.scan_status === 'pending') && (
              <button
                onClick={() => cancelScan(0)}
                style={{
                  marginLeft: 12, background: 'rgba(160,120,200,0.15)', color: '#a078c8',
                  border: '1px solid rgba(160,120,200,0.3)', borderRadius: 6,
                  padding: '2px 10px', fontSize: 11, cursor: 'pointer'
                }}
              >
                Cancel All
              </button>
            )}
          </div>
          <div className="table-container">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Project</th>
                  <th>Branch</th>
                  <th>Status</th>
                  <th>Last Scanned</th>
                  {isAdmin && <th>Actions</th>}
                </tr>
              </thead>
              <tbody>
                {projects.map((p) => (
                  <tr key={p.id}>
                    <td>
                      <div className="cell-name" style={{ cursor: 'pointer' }} onClick={() => navigate(`/projects/${p.id}`)}>
                        <a style={{ color: 'inherit', textDecoration: 'none' }}>{p.name}</a>
                      </div>
                      <div className="cell-url">{p.path_with_namespace}</div>
                    </td>
                    <td>{p.default_branch || '—'}</td>
                    <td>{statusBadge(p.scan_status)}</td>
                    <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                      {p.last_scanned_at ? new Date(p.last_scanned_at).toLocaleString() : 'Never'}
                    </td>
                    {isAdmin && (
                      <td className="cell-actions">
                        <button
                          className="btn-sm btn-edit"
                          onClick={() => triggerScan(p.id)}
                          disabled={scanning.has(p.id) || p.scan_status === 'scanning' || p.scan_status === 'pending'}
                        >
                          {scanning.has(p.id) ? '...' : p.scan_status === 'scanning' || p.scan_status === 'pending' ? 'Scanning' : 'Scan'}
                        </button>
                        {(p.scan_status === 'scanning' || p.scan_status === 'pending') && (
                          <button
                            className="btn-sm"
                            onClick={() => cancelScan(p.id)}
                            disabled={cancelling.has(p.id)}
                            style={{
                              marginLeft: 6, background: 'rgba(160,120,200,0.15)', color: '#a078c8',
                              border: '1px solid rgba(160,120,200,0.3)'
                            }}
                          >
                            {cancelling.has(p.id) ? '...' : 'Cancel'}
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
              <Pagination
                page={page}
                totalPages={totalPages}
                total={total}
                perPage={perPage}
                onPageChange={setPage}
              />
        </>
      )}
    </div>
  );
}
