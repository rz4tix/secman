import Pagination from '../components/Pagination';
import { DependencyTable, FindingsTable } from '../components/tables';
import { EmptyState, LoadError, Loading, PageHeader, SearchBox, Select, Tabs } from '../components/ui';
import { ECOSYSTEMS, FINDING_TYPES, SEVERITIES, capitalize, plural, withQuery } from '../lib/format';
import { useApi, useDebounced, useFilters } from '../lib/hooks';
import type { DependencyPage, Finding, Page, Project } from '../lib/types';

const perPage = 25;

const severityOptions: [string, string][] = SEVERITIES.map((s) => [s, capitalize(s)]);

export default function Findings() {
  const filters = useFilters();
  const tab = filters.get('tab') === 'dependencies' ? 'dependencies' : 'findings';
  const project = filters.get('project');
  const search = useDebounced(filters.get('q'));

  const projects = useApi<Project[]>('/projects');
  // Totals for the tabs, which only the project choice changes.
  const findingTotal = useApi<Page<Finding>>(withQuery('/findings', { project_id: project, per_page: 1 }));
  const dependencyTotal = useApi<DependencyPage>(withQuery('/dependencies', { project_id: project, per_page: 1 }));

  const findings = useApi<Page<Finding>>(tab !== 'findings' ? null : withQuery('/findings', {
    project_id: project, severity: filters.get('severity'), type: filters.get('type'), q: search,
    page: filters.page, per_page: perPage,
  }));
  const dependencies = useApi<DependencyPage>(tab !== 'dependencies' ? null : withQuery('/dependencies', {
    project_id: project, risk_level: filters.get('risk'), dependency_type: filters.get('ecosystem'),
    malicious_only: filters.get('malicious') === 'true', q: search,
    page: filters.page, per_page: perPage,
  }));

  const list = tab === 'findings' ? findings : dependencies;
  const data = list.data;
  const count = tab === 'findings' ? findings.data?.items.length : dependencies.data?.dependencies.length;
  const unfiltered = (tab === 'findings' ? findingTotal : dependencyTotal).data?.total;
  const noun = tab === 'findings' ? ['finding', 'findings'] : ['dependency', 'dependencies'];

  const refresh = () => {
    list.reload();
    findingTotal.reload();
    dependencyTotal.reload();
  };

  const projectOptions: [string, string][] = [
    ['', 'All projects'],
    ...(projects.data ?? []).map((p): [string, string] => [String(p.id), p.path_with_namespace]),
  ];

  return (
    <div className="page">
      <PageHeader
        title="Findings"
        subtitle="Vulnerabilities, secrets and supply-chain risks across projects"
        actions={
          <button type="button" className="btn-secondary" onClick={refresh}>Refresh</button>
        }
      />

      <Tabs
        label="Kind of result"
        active={tab}
        onChange={(next) => filters.set('tab', next === 'findings' ? '' : next)}
        tabs={[
          { id: 'findings', label: 'Findings', count: findingTotal.data?.total },
          { id: 'dependencies', label: 'Dependencies', count: dependencyTotal.data?.total },
        ]}
      />

      <div role="tabpanel">
        <div className="toolbar">
          <SearchBox
            label={tab === 'findings' ? 'Search title, file or project' : 'Search package, file or project'}
            value={filters.get('q')}
            onChange={(value) => filters.set('q', value)}
          />
          <Select label="Project" value={project} options={projectOptions} onChange={(v) => filters.set('project', v)} />
          {tab === 'findings' ? (
            <>
              <Select label="Severity" value={filters.get('severity')} onChange={(v) => filters.set('severity', v)}
                options={[['', 'Any severity'], ...severityOptions]} />
              <Select label="Type" value={filters.get('type')} onChange={(v) => filters.set('type', v)}
                options={[['', 'Any type'], ...FINDING_TYPES]} />
            </>
          ) : (
            <>
              <Select label="Risk" value={filters.get('risk')} onChange={(v) => filters.set('risk', v)}
                options={[['', 'Any risk'], ...severityOptions.slice(0, 4)]} />
              <Select label="Ecosystem" value={filters.get('ecosystem')} onChange={(v) => filters.set('ecosystem', v)}
                options={[['', 'All ecosystems'], ...ECOSYSTEMS]} />
              <label className="check">
                <input type="checkbox" checked={filters.get('malicious') === 'true'}
                  onChange={(e) => filters.set('malicious', e.target.checked ? 'true' : '')} />
                Known malicious only
              </label>
            </>
          )}
        </div>

        {list.error && <LoadError message={list.error} onRetry={list.reload} />}

        {!data ? (
          !list.error && <Loading>Loading...</Loading>
        ) : data.total === 0 ? (
          unfiltered ? (
            <EmptyState icon="lens" title="Nothing matches"><p>Change the search or the filters.</p></EmptyState>
          ) : (
            <EmptyState icon={tab === 'findings' ? 'lens' : 'crate'} title={tab === 'findings' ? 'No findings yet' : 'No flagged dependencies'}>
              <p>Results appear here after a project is scanned.</p>
            </EmptyState>
          )
        ) : (
          <>
            <p className="summary" role="status">
              {unfiltered !== undefined && data.total < unfiltered
                ? `${data.total} of ${plural(unfiltered, noun[0], noun[1])} match, worst first`
                : `${plural(data.total, noun[0], noun[1])}, worst first`}
            </p>
            {count === 0 ? (
              <div className="empty-state">
                <p>There is nothing on this page.</p>
                <button type="button" className="btn-secondary" onClick={() => filters.set('page', 1)}>
                  Go to the first page
                </button>
              </div>
            ) : tab === 'findings' ? (
              <FindingsTable findings={findings.data!.items} showProject />
            ) : (
              <DependencyTable dependencies={dependencies.data!.dependencies} showProject />
            )}
          </>
        )}
        {data && (
          <Pagination page={filters.page} totalPages={data.total_pages} total={data.total} perPage={perPage}
            onPageChange={(page) => filters.set('page', page)} />
        )}
      </div>
    </div>
  );
}
