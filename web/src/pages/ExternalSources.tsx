import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import api from '../api/client';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from '../components/Toast';
import Pagination from '../components/Pagination';
import { SourcesTable } from '../components/tables';
import { EmptyState, LoadError, Loading, PageHeader, SearchBox, Select, Tabs } from '../components/ui';
import { SEVERITIES, SOURCE_TYPES, capitalize, errorMessage, formatDate, plural, withQuery } from '../lib/format';
import { useApi, useDebounced, useFilters } from '../lib/hooks';
import type { AllowedHost, ExternalSource, Page, Project } from '../lib/types';

const perPage = 25;

export default function ExternalSources() {
  const filters = useFilters();
  const tab = filters.get('tab') === 'hosts' ? 'hosts' : 'sources';
  const hosts = useApi<AllowedHost[]>('/external-source/allowlist');
  const total = useApi<Page<ExternalSource>>('/external-source/findings?per_page=1');
  const [exporting, setExporting] = useState(false);
  const { addToast } = useToast();

  const search = useDebounced(filters.get('q'));
  const selection = {
    project_id: filters.get('project'), risk_level: filters.get('risk'),
    source_type: filters.get('kind'), q: search,
  };

  // The file holds every match, not only the page on screen. It is fetched
  // rather than linked, because the request needs the access token.
  const exportCSV = async () => {
    setExporting(true);
    try {
      const { data } = await api.get(withQuery('/external-source/export', selection), { responseType: 'blob' });
      const url = URL.createObjectURL(data);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'external_sources.csv';
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      addToast(errorMessage(err, 'Failed to export'), 'error');
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="page">
      <PageHeader
        title="External Sources"
        subtitle="Places outside your trusted hosts that projects take code, packages or images from"
        actions={tab === 'sources' && (
          <button type="button" className="btn-secondary" onClick={exportCSV} disabled={exporting || !total.data?.total}>
            {exporting ? 'Exporting...' : 'Export CSV'}
          </button>
        )}
      />

      <Tabs
        label="External sources"
        active={tab}
        onChange={(next) => filters.set('tab', next === 'sources' ? '' : next)}
        tabs={[
          { id: 'sources', label: 'Sources found', count: total.data?.total },
          { id: 'hosts', label: 'Trusted hosts', count: hosts.data?.length },
        ]}
      />

      <div role="tabpanel">
        {tab === 'sources'
          ? <Sources selection={selection} unfiltered={total.data?.total} />
          : <TrustedHosts list={hosts} />}
      </div>
    </div>
  );
}

function Sources({ selection, unfiltered }: {
  selection: { project_id: string; risk_level: string; source_type: string; q: string };
  unfiltered: number | undefined;
}) {
  const filters = useFilters();
  const isAdmin = useAuth().user?.role === 'admin';
  const projects = useApi<Project[]>('/projects');
  const list = useApi<Page<ExternalSource>>(withQuery('/external-source/findings', {
    ...selection, page: filters.page, per_page: perPage,
  }));
  const data = list.data;

  return (
    <>
      <div className="toolbar">
        <SearchBox label="Search source, owner or file" value={filters.get('q')} onChange={(v) => filters.set('q', v)} />
        <Select label="Project" value={filters.get('project')} onChange={(v) => filters.set('project', v)}
          options={[['', 'All projects'], ...(projects.data ?? []).map((p): [string, string] => [String(p.id), p.path_with_namespace])]} />
        <Select label="Risk" value={filters.get('risk')} onChange={(v) => filters.set('risk', v)}
          options={[['', 'Any risk'], ...SEVERITIES.slice(0, 4).map((s): [string, string] => [s, capitalize(s)])]} />
        <Select label="Kind of source" value={filters.get('kind')} onChange={(v) => filters.set('kind', v)}
          options={[['', 'Any kind'], ...SOURCE_TYPES]} />
      </div>

      {list.error && <LoadError message={list.error} onRetry={list.reload} />}

      {!data ? (
        !list.error && <Loading>Loading...</Loading>
      ) : data.total === 0 ? (
        unfiltered ? (
          <EmptyState icon="lens" title="Nothing matches"><p>Change the search or the filters.</p></EmptyState>
        ) : (
          <EmptyState icon="signpost" title="Nothing checked yet">
            <p>
              {isAdmin ? (
                <>
                  Open a <Link to="/projects">project</Link>, go to its External sources tab and choose
                  Check external sources.
                </>
              ) : 'Sources appear here after an administrator checks a project.'}
            </p>
          </EmptyState>
        )
      ) : (
        <>
          <p className="summary" role="status">{plural(data.total, 'source')}, riskiest first</p>
          <SourcesTable sources={data.items} showProject />
          <Pagination page={filters.page} totalPages={data.total_pages} total={data.total} perPage={perPage}
            onPageChange={(page) => filters.set('page', page)} />
        </>
      )}
    </>
  );
}

function TrustedHosts({ list }: {
  list: { data: AllowedHost[] | null; error: string | null; reload: () => Promise<void> };
}) {
  const isAdmin = useAuth().user?.role === 'admin';
  const { addToast } = useToast();
  const [host, setHost] = useState('');
  const [label, setLabel] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const add = async (event: FormEvent) => {
    event.preventDefault();
    if (!host.trim()) {
      setError('Enter a host name such as git.example.com');
      return;
    }
    setSaving(true);
    setError('');
    try {
      const { data } = await api.post('/external-source/allowlist', { host, label });
      addToast(`${data.data.host} is now trusted`, 'success');
      setHost('');
      setLabel('');
      list.reload();
    } catch (err) {
      setError(errorMessage(err, 'Failed to add the host'));
    } finally {
      setSaving(false);
    }
  };

  const remove = async (entry: AllowedHost) => {
    if (!confirm(`Stop trusting ${entry.host}?`)) return;
    try {
      await api.delete(`/external-source/allowlist/${entry.id}`);
      addToast(`${entry.host} is no longer trusted`, 'success');
    } catch (err) {
      addToast(errorMessage(err, 'Failed to remove the host'), 'error');
    }
    list.reload();
  };

  return (
    <>
      <p className="form-help">
        A check does not list anything taken from these hosts or their subdomains, or from the official package
        registries. A change applies from the next check.
      </p>

      {isAdmin && (
        <form className="card host-form" onSubmit={add} noValidate>
          <div className="field">
            <label htmlFor="host">Host</label>
            <input id="host" value={host} onChange={(e) => setHost(e.target.value)} placeholder="git.example.com" />
          </div>
          <div className="field">
            <label htmlFor="host-label">Note (optional)</label>
            <input id="host-label" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Company GitLab" />
          </div>
          <button type="submit" className="btn-primary" disabled={saving}>{saving ? 'Adding...' : 'Trust host'}</button>
          {error && <p className="form-error" role="alert">{error}</p>}
        </form>
      )}

      {list.error && <LoadError message={list.error} onRetry={list.reload} />}

      {!list.data ? (
        !list.error && <Loading>Loading...</Loading>
      ) : list.data.length === 0 ? (
        <EmptyState icon="signpost" title="No trusted hosts"><p>Every outside source is listed.</p></EmptyState>
      ) : (
        <div className="table-container">
          <table className="data-table stack">
            <thead>
              <tr><th className="col-wide">Host</th><th>Note</th><th>Added</th>{isAdmin && <th>Actions</th>}</tr>
            </thead>
            <tbody>
              {list.data.map((entry) => (
                <tr key={entry.id}>
                  <td data-label="Host" className="col-wide"><code className="package">{entry.host}</code></td>
                  <td data-label="Note">{entry.label || <span className="muted">—</span>}</td>
                  <td data-label="Added" className="date">{formatDate(entry.created_at)}</td>
                  {isAdmin && (
                    <td data-label="Actions">
                      <button type="button" className="btn-sm btn-delete" onClick={() => remove(entry)}>Remove</button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
