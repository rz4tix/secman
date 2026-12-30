import { useState } from 'react';
import { Link } from 'react-router-dom';
import api from '../api/client';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from '../components/Toast';
import Pagination from '../components/Pagination';
import { EmptyState, LoadError, Loading, PageHeader, ScanStatus, SearchBox, Select } from '../components/ui';
import { errorMessage, formatDateTime, isActive, plural } from '../lib/format';
import { useApi, useFilters, usePolling } from '../lib/hooks';
import type { Project } from '../lib/types';

const perPage = 25;

const STATUS_FILTERS = [
  ['', 'Any status'], ['active', 'Scanning or queued'], ['completed', 'Scanned'],
  ['partial', 'Incomplete'], ['failed', 'Failed'], ['no_manifests', 'No manifests'],
  ['skipped_empty', 'Empty repository'], ['never', 'Not scanned'], ['cancelled', 'Cancelled'],
] as const;

const SORTS = [
  ['', 'Sort by name'], ['findings', 'Most findings first'], ['oldest', 'Longest unscanned first'],
] as const;

const matchesStatus = (project: Project, filter: string) =>
  !filter || (filter === 'active' ? isActive(project.scan_status) : project.scan_status === filter);

const time = (value?: string | null) => (value ? new Date(value).getTime() : 0);

export default function Projects() {
  const isAdmin = useAuth().user?.role === 'admin';
  const { addToast } = useToast();
  const list = useApi<Project[]>('/projects');
  const filters = useFilters();
  // Requests in flight, by name, so their buttons cannot be pressed twice.
  const [busy, setBusy] = useState<Set<string>>(new Set());

  const all = list.data ?? [];
  const inProgress = all.filter((p) => isActive(p.scan_status)).length;
  usePolling(inProgress > 0, list.reload);

  const act = async (name: string, request: () => Promise<string>, failure: string) => {
    setBusy((previous) => new Set(previous).add(name));
    try {
      addToast(await request(), 'success');
    } catch (err) {
      addToast(errorMessage(err, failure), 'error');
    } finally {
      await list.reload();
      setBusy((previous) => {
        const next = new Set(previous);
        next.delete(name);
        return next;
      });
    }
  };

  const sync = () => act('sync', async () => {
    const { data } = await api.post('/projects/sync');
    return `Synced ${plural(data.data.projects_found, 'project')} from GitLab`;
  }, 'Failed to sync projects');

  const scanAll = () => act('scan-all', async () => {
    const { data } = await api.post('/projects/scan-all');
    const { job_count: queued, skipped = 0 } = data.data;
    if (!queued && !skipped) return 'There are no projects to scan';
    return `Queued ${plural(queued, 'scan')}${skipped ? `, ${skipped} already queued` : ''}`;
  }, 'Failed to start the scans');

  const cancelAll = () => {
    if (!confirm('Cancel every queued and running scan?')) return;
    act('cancel-all', async () => {
      const { data } = await api.post('/scan-jobs/cancel-all');
      return `Cancelled ${plural(data.data.cancelled, 'scan')}`;
    }, 'Failed to cancel the scans');
  };

  const scan = (p: Project) => act(`scan-${p.id}`, async () => {
    const { data } = await api.post(`/projects/${p.id}/scan`);
    return data.data.job_count ? `Scan queued for ${p.name}` : `${p.name} is already queued`;
  }, `Failed to start a scan of ${p.name}`);

  const cancel = (p: Project) => act(`cancel-${p.id}`, async () => {
    await api.post(`/projects/${p.id}/cancel`);
    return `Cancelled the scan of ${p.name}`;
  }, `Failed to cancel the scan of ${p.name}`);

  const search = filters.get('q');
  const status = filters.get('status');
  const sort = filters.get('sort');

  const term = search.trim().toLowerCase();
  const matching = all.filter((p) =>
    matchesStatus(p, status) && p.path_with_namespace.concat(' ', p.name).toLowerCase().includes(term));
  if (sort === 'findings') {
    matching.sort((a, b) => b.severe_findings - a.severe_findings || b.open_findings - a.open_findings);
  } else if (sort === 'oldest') {
    matching.sort((a, b) => time(a.last_scanned_at) - time(b.last_scanned_at));
  }

  const totalPages = Math.max(1, Math.ceil(matching.length / perPage));
  const page = Math.min(filters.page, totalPages);
  const shown = matching.slice((page - 1) * perPage, page * perPage);
  const failed = all.filter((p) => p.scan_status === 'failed').length;
  const incomplete = all.filter((p) => p.scan_status === 'partial').length;

  return (
    <div className="page">
      <PageHeader
        title="Projects"
        subtitle="Discovered GitLab projects and their scan status"
        actions={
          <>
            {isAdmin && (
              <>
                <button type="button" className="btn-secondary" onClick={sync} disabled={busy.has('sync')}>
                  {busy.has('sync') ? 'Syncing...' : 'Sync projects'}
                </button>
                <button type="button" className="btn-primary" onClick={scanAll} disabled={busy.has('scan-all') || !all.length}>
                  {busy.has('scan-all') ? 'Queuing...' : 'Scan all'}
                </button>
              </>
            )}
            <button type="button" className="btn-secondary" onClick={list.reload}>Refresh</button>
          </>
        }
      />

      {list.error && <LoadError message={list.error} onRetry={list.reload} />}

      {!list.data ? (
        !list.error && <Loading>Loading projects...</Loading>
      ) : all.length === 0 ? (
        <EmptyState icon="crate" title="No projects yet">
          {isAdmin ? (
            <>
              <p>
                Sync pulls projects from your GitLab connection.{' '}
                <Link to="/gitlab-connections">Add a connection</Link> first if you have none.
              </p>
              <button type="button" className="btn-primary" onClick={sync} disabled={busy.has('sync')}>
                {busy.has('sync') ? 'Syncing...' : 'Sync projects'}
              </button>
            </>
          ) : (
            <p>You see a project once an administrator gives you access to it.</p>
          )}
        </EmptyState>
      ) : (
        <>
          <div className="toolbar">
            <SearchBox label="Search projects" value={search} onChange={(value) => filters.set('q', value)} />
            <Select label="Scan status" value={status} options={STATUS_FILTERS} onChange={(value) => filters.set('status', value)} />
            <Select label="Order" value={sort} options={SORTS} onChange={(value) => filters.set('sort', value)} />
          </div>

          <p className="summary" role="status">
            {matching.length === all.length
              ? plural(all.length, 'project')
              : `${matching.length} of ${plural(all.length, 'project')}`}
            {inProgress > 0 && `, ${inProgress} scanning or queued`}
            {failed > 0 && `, ${failed} failed`}
            {incomplete > 0 && `, ${incomplete} incomplete`}
            {isAdmin && inProgress > 0 && (
              <button type="button" className="btn-sm btn-delete" onClick={cancelAll} disabled={busy.has('cancel-all')}>
                Cancel all scans
              </button>
            )}
          </p>

          {matching.length === 0 ? (
            <EmptyState icon="lens" title="Nothing matches">
              <p>Change the search or the status filter.</p>
            </EmptyState>
          ) : (
            <div className="table-container">
              <table className="data-table stack">
                <thead>
                  <tr>
                    <th className="col-wide">Project</th><th>Open findings</th><th>Status</th><th>Last scanned</th>
                    {isAdmin && <th>Actions</th>}
                  </tr>
                </thead>
                <tbody>
                  {shown.map((p) => (
                    <tr key={p.id}>
                      <td data-label="Project" className="col-wide">
                        <Link className="cell-name" to={`/projects/${p.id}`}>{p.name}</Link>
                        <div className="cell-url">{p.path_with_namespace}</div>
                      </td>
                      <td data-label="Open findings">
                        <span className="count">{p.open_findings}</span>
                        {p.severe_findings > 0 && (
                          <span className="stamp sev-critical">{p.severe_findings} severe</span>
                        )}
                      </td>
                      <td data-label="Status"><ScanStatus status={p.scan_status} /></td>
                      <td data-label="Last scanned" className="date">{formatDateTime(p.last_scanned_at)}</td>
                      {isAdmin && (
                        <td data-label="Actions">
                          <div className="cell-actions">
                            {isActive(p.scan_status) ? (
                              <button type="button" className="btn-sm btn-delete" onClick={() => cancel(p)} disabled={busy.has(`cancel-${p.id}`)}>
                                Cancel
                              </button>
                            ) : (
                              <button type="button" className="btn-sm btn-edit" onClick={() => scan(p)} disabled={busy.has(`scan-${p.id}`)}>
                                Scan
                              </button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <Pagination page={page} totalPages={totalPages} total={matching.length} perPage={perPage}
            onPageChange={(next) => filters.set('page', next)} />
        </>
      )}
    </div>
  );
}
