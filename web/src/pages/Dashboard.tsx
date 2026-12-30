import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../api/client';
import { useToast } from '../components/Toast';
import { useAuth } from '../contexts/AuthContext';

interface Stats {
  total_users: number;
  total_groups: number;
  total_projects: number;
  total_findings: number;
  total_dependencies: number;
  scan_jobs_running: number;
}

const statCards = [
  { key: 'total_users', label: 'Users', icon: '👤', color: '#4f8cff' },
  { key: 'total_groups', label: 'Groups', icon: '📁', color: '#a78bfa' },
  { key: 'total_projects', label: 'Projects', icon: '📦', color: '#34d399' },
  { key: 'total_findings', label: 'Findings', icon: '🔍', color: '#f472b6' },
  { key: 'total_dependencies', label: 'Dependencies', icon: '📋', color: '#fbbf24' },
  { key: 'scan_jobs_running', label: 'Scans Running', icon: '⚡', color: '#60a5fa' },
];

export default function Dashboard() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const { addToast } = useToast();
  const navigate = useNavigate();
  const isAdmin = useAuth().user?.role === 'admin';

  const loadStats = () => {
    api.get('/stats')
      .then(({ data }) => {
        setStats(data.data);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { loadStats(); }, []);

  const syncProjects = async () => {
    setSyncing(true);
    try {
      const { data } = await api.post('/projects/sync');
      const result = data?.data || {};
      addToast(result.message || 'Sync completed', 'success');
      loadStats();
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to sync', 'error');
    } finally {
      setSyncing(false);
    }
  };

  if (loading) {
    return (
      <div className="page-loading">
        <div className="spinner" />
        <p>Loading dashboard...</p>
      </div>
    );
  }

  return (
    <div className="page dashboard-page">
      <div className="page-header">
        <div>
          <h1>Dashboard</h1>
          <p>Overview of your security scanning platform</p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {isAdmin && (
            <button className="btn-secondary" onClick={syncProjects} disabled={syncing}>
              {syncing ? '⟳ Syncing...' : '⟳ Sync Projects'}
            </button>
          )}
        </div>
      </div>

      <div className="stats-grid">
        {statCards.map((card) => (
          <div
            key={card.key}
            className="stat-card"
            style={{ '--accent': card.color } as React.CSSProperties}
            onClick={() => {
              if (card.key === 'total_projects') navigate('/projects');
              if (card.key === 'total_findings') navigate('/findings');
              if (card.key === 'total_groups') navigate('/projects');
            }}
          >
            <div className="stat-icon">{card.icon}</div>
            <div className="stat-value">
              {stats ? (stats as any)[card.key] ?? '—' : '—'}
            </div>
            <div className="stat-label">{card.label}</div>
          </div>
        ))}
      </div>

    </div>
  );
}
