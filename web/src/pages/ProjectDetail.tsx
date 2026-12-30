import { useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router-dom';
import api from '../api/client';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from '../components/Toast';
import Pagination from '../components/Pagination';
import { DependencyTable, FindingsTable, SourcesTable } from '../components/tables';
import {
  EmptyState, LoadError, Loading, PageHeader, ScanStatus, SearchBox, Select, Tabs,
} from '../components/ui';
import {
  ECOSYSTEMS, SEVERITIES, capitalize, errorMessage, formatDateTime, isActive, plural, webURL, withQuery,
} from '../lib/format';
import { useApi, useDebounced, useFilters, usePolling } from '../lib/hooks';
import type {
  Branch, DependencyPage, ExternalSource, Finding, Page, Project, ScanJob,
} from '../lib/types';

const perPage = 20;

const TABS = ['findings', 'dependencies', 'sources', 'branches', 'history'] as const;
type TabID = (typeof TABS)[number];

const severityOptions: [string, string][] = [
  ['', 'Any severity'], ...SEVERITIES.map((s): [string, string] => [s, capitalize(s)]),
];

export default function ProjectDetail() {
  const { id = '' } = useParams<{ id: string }>();
  // A new project starts with fresh state, never showing the previous one.
  return <ProjectView key={id} id={id} />;
}

function ProjectView({ id }: { id: string }) {
  const { addToast } = useToast();
  const isAdmin = useAuth().user?.role === 'admin';
  const filters = useFilters();
  const requested = filters.get('tab') as TabID;
  const tab = TABS.includes(requested) ? requested : 'findings';
  const [busy, setBusy] = useState<Set<string>>(new Set());
  const [summary, setSummary] = useState<string | null>(null);

  const search = useDebounced(filters.get('q'));
  const project = useApi<Project>(`/projects/${id}`);
  const recentJobs = useApi<Page<ScanJob>>(`/scan-jobs?project_id=${id}&per_page=50`);
  const branches = useApi<Branch[]>(`/projects/${id}/branches`);
  // Totals for the tabs, which the filters below must not change.
  const dependencyTotal = useApi<DependencyPage>(`/projects/${id}/dependencies?per_page=1`);
  const sourceTotal = useApi<Page<ExternalSource>>(`/external-source/projects/${id}/findings?per_page=1`);

  const findings = useApi<Page<Finding>>(tab !== 'findings' ? null : withQuery(`/projects/${id}/findings`, {
    severity: filters.get('severity'), branch: filters.get('branch'), q: search,
    page: filters.page, per_page: perPage,
  }));
  const dependencies = useApi<DependencyPage>(tab !== 'dependencies' ? null : withQuery(`/projects/${id}/dependencies`, {
    risk_level: filters.get('risk'), dependency_type: filters.get('ecosystem'),
    malicious_only: filters.get('malicious') === 'true', q: search,
    page: filters.page, per_page: perPage,
  }));
  const sources = useApi<Page<ExternalSource>>(tab !== 'sources' ? null : withQuery(`/external-source/projects/${id}/findings`, {
    page: filters.page, per_page: perPage,
  }));
  const history = useApi<Page<ScanJob>>(tab !== 'history' ? null : withQuery('/scan-jobs', {
    project_id: id, page: filters.page, per_page: perPage,
  }));

  const jobs = recentJobs.data?.items ?? [];
  const checkingSources = jobs.some((j) => j.scan_type === 'external_source' && isActive(j.status));
  const fullScan = !!project.data && isActive(project.data.scan_status);

  const reload = () => Promise.all([
    project.reload(), recentJobs.reload(), dependencyTotal.reload(), sourceTotal.reload(),
    findings.reload(), dependencies.reload(), sources.reload(), history.reload(),
    tab === 'branches' ? branches.reload() : undefined,
  ]);
  usePolling(fullScan || jobs.some((j) => isActive(j.status)), reload);

  // Runs one action at a time per name, reports it, then refreshes the status.
  const act = async (name: string, request: () => Promise<string | void>, failure: string) => {
    setBusy((previous) => new Set(previous).add(name));
    try {
      const message = await request();
      if (message) addToast(message, 'success');
    } catch (err) {
      addToast(errorMessage(err, failure), 'error');
    } finally {
      await Promise.all([project.reload(), recentJobs.reload(), history.reload()]);
      setBusy((previous) => {
        const next = new Set(previous);
        next.delete(name);
        return next;
      });
    }
  };

  const scan = () => act('scan', async () => {
    const { data } = await api.post(`/projects/${id}/scan`);
    const count: number = data.data.job_count;
    return count ? `Scan queued for ${plural(count, 'branch', 'branches')}` : 'Every branch is already queued';
  }, 'Failed to start the scan');

  const cancelScans = () => act('cancel', async () => {
    const { data } = await api.post(`/projects/${id}/cancel`);
    return `Cancelled ${plural(data.data.cancelled, 'scan')}`;
  }, 'Failed to cancel the scan');

  const cancelJob = (job: ScanJob) => act(`job-${job.id}`, async () => {
    await api.post(`/scan-jobs/${job.id}/cancel`);
    return `Cancelled scan ${job.id}`;
  }, 'Failed to cancel the scan');

  const checkSources = () => act('sources', async () => {
    await api.post(`/external-source/projects/${id}/scan`);
    return 'External source check queued';
  }, 'Failed to start the check');

  const summarize = () => act('summary', async () => {
    setSummary(null);
    const { data } = await api.post(`/projects/${id}/llm-summary`);
    setSummary(data.data.summary || 'The model returned an empty summary.');
  }, 'Failed to write a summary');

  const back = <Link className="back-link" to="/projects">All projects</Link>;
  const p = project.data;

  if (!p) {
    return (
      <div className="page">
        <PageHeader title="Project" back={back} />
        {project.error
          ? <LoadError message={project.error} onRetry={project.reload} />
          : <Loading>Loading project...</Loading>}
      </div>
    );
  }

  const gitlabURL = webURL(p.web_url);
  const filtered = !!(filters.get('q') || filters.get('severity') || filters.get('branch'));
  const nothingMatches = (
    <EmptyState icon="lens" title="Nothing matches"><p>Change the search or the filters.</p></EmptyState>
  );
  const goToPage = (page: number) => filters.set('page', page);

  return (
    <div className="page">
      <PageHeader
        title={p.name}
        back={back}
        badge={<ScanStatus status={p.scan_status} />}
        subtitle={
          <>
            {p.path_with_namespace}
            {p.default_branch && <>, default branch <code>{p.default_branch}</code></>}
            <br />Last scanned: {formatDateTime(p.last_scanned_at, 'never')}
          </>
        }
        actions={
          <>
            {isAdmin && (fullScan ? (
              <button type="button" className="btn-primary" onClick={cancelScans} disabled={busy.has('cancel')}>
                Cancel scan
              </button>
            ) : (
              <button type="button" className="btn-primary" onClick={scan} disabled={busy.has('scan')}>
                {busy.has('scan') ? 'Queuing...' : 'Scan all branches'}
              </button>
            ))}
            {isAdmin && (
              <button type="button" className="btn-secondary" onClick={summarize} disabled={busy.has('summary')}>
                {busy.has('summary') ? 'Writing...' : 'LLM summary'}
              </button>
            )}
            {gitlabURL && (
              <a className="btn-secondary" href={gitlabURL} target="_blank" rel="noopener noreferrer">Open in GitLab</a>
            )}
          </>
        }
      />

      {project.error && <LoadError message={project.error} onRetry={reload} />}
      {p.description && <p className="description">{p.description}</p>}

      {summary !== null && (
        <section className="card">
          <div className="card-head">
            <h2>Supply-chain summary</h2>
            <button type="button" className="btn-sm btn-edit" onClick={() => setSummary(null)}>Close</button>
          </div>
          <div className="summary-text">{summary}</div>
        </section>
      )}

      <Tabs
        label="Project results"
        active={tab}
        onChange={(next) => filters.set('tab', next)}
        tabs={[
          { id: 'findings', label: 'Findings', count: p.open_findings },
          { id: 'dependencies', label: 'Dependencies', count: dependencyTotal.data?.total },
          { id: 'sources', label: 'External sources', count: sourceTotal.data?.total },
          { id: 'branches', label: 'Branches', count: branches.data?.length },
          { id: 'history', label: 'Scan history' },
        ]}
      />

      <div role="tabpanel">
        {tab === 'findings' && (
          <Results
            list={findings}
            count={findings.data?.items.length}
            page={filters.page}
            onPage={goToPage}
            toolbar={
              <>
                <SearchBox label="Search title or file" value={filters.get('q')} onChange={(v) => filters.set('q', v)} />
                <Select label="Severity" value={filters.get('severity')} options={severityOptions}
                  onChange={(v) => filters.set('severity', v)} />
                <Select label="Branch" value={filters.get('branch')} onChange={(v) => filters.set('branch', v)}
                  options={[['', 'All branches'], ...(branches.data ?? []).map((b): [string, string] => [b.name, b.name])]} />
              </>
            }
            empty={filtered ? nothingMatches : (
              <EmptyState icon="lens" title="No findings">
                <p>
                  {p.last_scanned_at
                    ? 'The last scan turned up nothing.'
                    : isAdmin ? 'Choose Scan all branches to check this project.'
                      : 'Findings appear here after an administrator scans this project.'}
                </p>
              </EmptyState>
            )}
          >
            {findings.data && <FindingsTable findings={findings.data.items} />}
          </Results>
        )}

        {tab === 'dependencies' && (
          <Results
            list={dependencies}
            count={dependencies.data?.dependencies.length}
            page={filters.page}
            onPage={goToPage}
            toolbar={
              <>
                <SearchBox label="Search package or file" value={filters.get('q')} onChange={(v) => filters.set('q', v)} />
                <Select label="Risk" value={filters.get('risk')} onChange={(v) => filters.set('risk', v)}
                  options={[['', 'Any risk'], ...severityOptions.slice(1, 5)]} />
                <Select label="Ecosystem" value={filters.get('ecosystem')} onChange={(v) => filters.set('ecosystem', v)}
                  options={[['', 'All ecosystems'], ...ECOSYSTEMS]} />
                <label className="check">
                  <input type="checkbox" checked={filters.get('malicious') === 'true'}
                    onChange={(e) => filters.set('malicious', e.target.checked ? 'true' : '')} />
                  Known malicious only
                </label>
              </>
            }
            empty={dependencyTotal.data?.total ? nothingMatches : (
              <EmptyState icon="crate" title="No flagged dependencies">
                <p>Packages a scan considers risky are listed here.</p>
              </EmptyState>
            )}
          >
            {dependencies.data && <DependencyTable dependencies={dependencies.data.dependencies} />}
          </Results>
        )}

        {tab === 'sources' && (
          <Results
            list={sources}
            count={sources.data?.items.length}
            page={filters.page}
            onPage={goToPage}
            toolbar={isAdmin && (
              <button type="button" className="btn-secondary" onClick={checkSources}
                disabled={checkingSources || busy.has('sources')}>
                {checkingSources ? 'Checking...' : 'Check external sources'}
              </button>
            )}
            empty={
              <EmptyState icon="signpost" title="No external sources">
                <p>
                  Places outside your trusted hosts that this project takes code, packages or images from
                  are listed here{isAdmin ? ' after a check' : ''}.
                </p>
              </EmptyState>
            }
          >
            {sources.data && <SourcesTable sources={sources.data.items} />}
          </Results>
        )}

        {tab === 'branches' && (
          !branches.data ? (
            branches.error
              ? <LoadError message={branches.error} onRetry={branches.reload} />
              : <Loading>Asking GitLab for branches...</Loading>
          ) : branches.data.length === 0 ? (
            <EmptyState icon="signpost" title="No branches"><p>GitLab lists no branch for this project.</p></EmptyState>
          ) : (
            <div className="table-container">
              <table className="data-table stack">
                <thead>
                  <tr><th className="col-wide">Branch</th><th>Status</th><th>Last scanned</th><th>Open findings</th></tr>
                </thead>
                <tbody>
                  {branches.data.map((b) => (
                    <tr key={b.name}>
                      <td data-label="Branch" className="col-wide">
                        <code className="package">{b.name}</code>
                        {b.default && <span className="stamp">Default</span>}
                      </td>
                      <td data-label="Status"><ScanStatus status={b.scan_status} /></td>
                      <td data-label="Last scanned" className="date">{formatDateTime(b.last_scanned_at)}</td>
                      <td data-label="Open findings">
                        {b.open_findings > 0 ? (
                          <Link className="count" to={`/projects/${id}?branch=${encodeURIComponent(b.name)}`}>
                            {b.open_findings}
                          </Link>
                        ) : <span className="count">0</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        )}

        {tab === 'history' && (
          <Results
            list={history}
            count={history.data?.items.length}
            page={filters.page}
            onPage={goToPage}
            empty={<EmptyState icon="star" title="No scans yet"><p>Every scan of this project is recorded here.</p></EmptyState>}
          >
            <div className="table-container">
              <table className="data-table stack">
                <thead>
                  <tr>
                    <th>Scan</th><th>What</th><th>Status</th><th>Queued</th><th>Finished</th>
                    <th className="col-wide">Message</th>
                  </tr>
                </thead>
                <tbody>
                  {history.data?.items.map((j) => (
                    <tr key={j.id}>
                      <td data-label="Scan" className="date">#{j.id}</td>
                      <td data-label="What">
                        {j.scan_type === 'external_source' ? 'External source check' : 'Full scan'}
                        <div className="cell-note">{j.branch ? `branch ${j.branch}` : 'default branch'}</div>
                      </td>
                      <td data-label="Status"><ScanStatus status={j.status} /></td>
                      <td data-label="Queued" className="date">{formatDateTime(j.created_at)}</td>
                      <td data-label="Finished" className="date">{formatDateTime(j.completed_at, '—')}</td>
                      <td data-label="Message" className="col-wide">
                        {j.error_message && <div className="error-text">{j.error_message}</div>}
                        {isAdmin && isActive(j.status) && (
                          <button type="button" className="btn-sm btn-delete" onClick={() => cancelJob(j)}
                            disabled={busy.has(`job-${j.id}`)}>
                            Cancel
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Results>
        )}
      </div>
    </div>
  );
}

// One paged result list: toolbar, then loading, error, nothing or the table.
function Results({ list, count, page, onPage, toolbar, empty, children }: {
  list: { data: { total: number; total_pages: number } | null; error: string | null; reload: () => void };
  count: number | undefined;
  page: number;
  onPage: (page: number) => void;
  toolbar?: ReactNode;
  empty: ReactNode;
  children: ReactNode;
}) {
  const data = list.data;
  return (
    <>
      {toolbar && <div className="toolbar">{toolbar}</div>}
      {list.error && <LoadError message={list.error} onRetry={list.reload} />}
      {!data ? (
        !list.error && <Loading>Loading...</Loading>
      ) : data.total === 0 ? (
        empty
      ) : count === 0 ? (
        <div className="empty-state">
          <p>There is nothing on this page.</p>
          <button type="button" className="btn-secondary" onClick={() => onPage(1)}>Go to the first page</button>
        </div>
      ) : (
        children
      )}
      {data && (
        <Pagination page={page} totalPages={data.total_pages} total={data.total} perPage={perPage} onPageChange={onPage} />
      )}
    </>
  );
}
