import { useState } from 'react';
import { Link } from 'react-router-dom';
import api from '../api/client';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from '../components/Toast';
import PixelIcon, { type IconName } from '../components/PixelIcon';
import { FileLocation, LoadError, Loading, PageHeader, Severity } from '../components/ui';
import { SEVERITIES, capitalize, errorMessage, plural } from '../lib/format';
import { useApi, usePolling } from '../lib/hooks';
import type { Finding, Page, Stats } from '../lib/types';

export default function Dashboard() {
  const stats = useApi<Stats>('/stats');
  const worst = useApi<Page<Finding>>('/findings?status=open&per_page=5');
  const [syncing, setSyncing] = useState(false);
  const { addToast } = useToast();
  const isAdmin = useAuth().user?.role === 'admin';

  const reload = () => Promise.all([stats.reload(), worst.reload()]);
  const data = stats.data;
  usePolling(!!data && data.scan_jobs_running + data.scan_jobs_queued > 0, reload, 5000);

  const syncProjects = async () => {
    setSyncing(true);
    try {
      const { data: response } = await api.post('/projects/sync');
      addToast(`Synced ${plural(response.data.projects_found, 'project')} from GitLab`, 'success');
      reload();
    } catch (err) {
      addToast(errorMessage(err, 'Failed to sync projects'), 'error');
    } finally {
      setSyncing(false);
    }
  };

  const header = (
    <PageHeader
      title="Dashboard"
      subtitle="Overview of your security scanning platform"
      actions={isAdmin && (
        <button type="button" className="btn-secondary" onClick={syncProjects} disabled={syncing}>
          {syncing ? 'Syncing...' : 'Sync projects'}
        </button>
      )}
    />
  );

  if (!data) {
    return (
      <div className="page">
        {header}
        {stats.error
          ? <LoadError message={stats.error} onRetry={reload} />
          : <Loading>Loading dashboard...</Loading>}
      </div>
    );
  }

  return (
    <div className="page">
      {header}
      {stats.error && <LoadError message={stats.error} onRetry={reload} />}

      {data.total_projects === 0 && (
        <div className="card notice">
          <h2>No projects yet</h2>
          <p>
            {isAdmin ? (
              <><Link to="/gitlab-connections">Add a GitLab connection</Link>, then choose Sync projects.</>
            ) : (
              'You see projects once an administrator gives you access to them.'
            )}
          </p>
        </div>
      )}

      <div className="board">
        <MostWanted findings={worst.data?.items} total={worst.data?.total ?? 0} error={worst.error} onRetry={reload} />

        <div className="board-side">
          <SeverityTally counts={data.open_findings_by_severity} />
          <section className="card scans">
            <h2>Scans</h2>
            {data.scan_jobs_running + data.scan_jobs_queued === 0 ? (
              <p>No scan is running.</p>
            ) : (
              <p>
                <span className="blink" aria-hidden="true" />
                {data.scan_jobs_running} running, {data.scan_jobs_queued} queued
              </p>
            )}
            <Link to="/projects">{isAdmin ? 'Go to projects to start a scan' : 'Go to projects'}</Link>
          </section>
        </div>
      </div>

      <div className="stats-grid">
        <StatCard icon="crate" value={data.total_projects} label="Projects" to="/projects" />
        <StatCard icon="lens" value={data.total_findings} label="Findings" to="/findings" />
        <StatCard
          icon="signpost"
          value={data.total_dependencies}
          label="Flagged dependencies"
          note={data.malicious_dependencies > 0 ? `${data.malicious_dependencies} known malicious` : undefined}
          to="/findings?tab=dependencies"
        />
        <StatCard icon="link" value={data.total_groups} label="Groups" />
        <StatCard icon="posse" value={data.total_users} label="Users" to={isAdmin ? '/admin/users' : undefined} />
      </div>
    </div>
  );
}

// The page's poster: the worst open findings, worst first.
function MostWanted({ findings, total, error, onRetry }: {
  findings: Finding[] | undefined;
  total: number;
  error: string | null;
  onRetry: () => void;
}) {
  return (
    <section className="wanted" aria-labelledby="wanted-title">
      <div className="wanted-head">
        <h2 id="wanted-title">Most Wanted</h2>
        <p>The worst open findings</p>
      </div>

      {!findings ? (
        error ? <LoadError message={error} onRetry={onRetry} /> : <Loading>Loading findings...</Loading>
      ) : findings.length === 0 ? (
        <p className="wanted-empty">
          No open findings. Once a project is scanned, anything the scan turns up appears here.
        </p>
      ) : (
        <>
          <ol className="wanted-list">
            {findings.map((f) => (
              <li key={f.id}>
                <Severity level={f.severity} />
                <div className="wanted-body">
                  <Link className="wanted-name" to={`/projects/${f.project_id}`}>{f.title}</Link>
                  <div className="wanted-where">
                    in {f.project_name}
                    {f.branch && ` on ${f.branch}`}
                    {', '}
                    <FileLocation projectURL={f.project_web_url} branch={f.branch} path={f.file_path} line={f.line_number} />
                  </div>
                </div>
              </li>
            ))}
          </ol>
          <Link className="wanted-all" to="/findings">
            {total > findings.length ? `See all ${total} findings` : 'Open the findings list'}
          </Link>
        </>
      )}
    </section>
  );
}

function SeverityTally({ counts }: { counts: Record<string, number> }) {
  const largest = Math.max(1, ...SEVERITIES.map((level) => counts[level] ?? 0));
  return (
    <section className="card tally">
      <h2>Open findings</h2>
      {SEVERITIES.map((level) => {
        const count = counts[level] ?? 0;
        return (
          <Link key={level} className="tally-row" to={`/findings?severity=${level}`}>
            <span>{capitalize(level)}</span>
            <span className="tally-track">
              <span className={`tally-bar sev-${level}`} style={{ width: `${(count / largest) * 100}%` }} />
            </span>
            <strong>{count}</strong>
          </Link>
        );
      })}
    </section>
  );
}

function StatCard({ icon, value, label, note, to }: {
  icon: IconName;
  value: number;
  label: string;
  note?: string;
  to?: string;
}) {
  const content = (
    <>
      <div className="stat-icon"><PixelIcon name={icon} size={26} /></div>
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
      {note && <div className="stat-note">{note}</div>}
    </>
  );
  return to
    ? <Link className="stat-card stat-link" to={to}>{content}</Link>
    : <div className="stat-card">{content}</div>;
}
