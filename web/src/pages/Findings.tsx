import DependencyFilters from '../components/DependencyFilters';
import Pagination from '../components/Pagination';
import { DependencyTable, FindingsTable } from '../components/tables';
import { EmptyState, LoadError, Loading, PageHeader, SearchBox, Select, Tabs } from '../components/ui';
import { dependencyFiltered, dependencyQuery } from '../lib/dependencies';
import { FINDING_TYPES, SEVERITIES, capitalize, plural, withQuery } from '../lib/format';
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
  const dependencyTotal = useApi<DependencyPage>(withQuery('/dependencies', {
    project_id: project, flagged: true, per_page: 1,
  }));
  const dependencyRead = useApi<DependencyPage>(withQuery('/dependencies', { project_id: project, per_page: 1 }));

  const findings = useApi<Page<Finding>>(tab !== 'findings' ? null : withQuery('/findings', {
    project_id: project, severity: filters.get('severity'), type: filters.get('type'), q: search,
    page: filters.page, per_page: perPage,
  }));
  const dependencySelection = { ...dependencyQuery(filters.get, search), project_id: project };
  const dependencies = useApi<DependencyPage>(tab !== 'dependencies' ? null : withQuery('/dependencies', {
    ...dependencySelection, page: filters.page, per_page: perPage,
  }));

  const list = tab === 'findings' ? findings : dependencies;
  const data = list.data;
  const count = tab === 'findings' ? findings.data?.items.length : dependencies.data?.dependencies.length;
  const read = dependencyRead.data?.total ?? 0;
  const unfiltered = tab === 'findings' ? findingTotal.data?.total
    : (filters.get('show') === 'all' ? dependencyRead : dependencyTotal).data?.total;
  const noun = tab === 'findings' ? ['finding', 'findings'] : ['dependency', 'dependencies'];

  const refresh = () => {
    list.reload();
    findingTotal.reload();
    dependencyTotal.reload();
    dependencyRead.reload();
  };

  let empty = <EmptyState icon="lens" title="Nothing matches"><p>Change the search or the filters.</p></EmptyState>;
  if (tab === 'findings' && !unfiltered) {
    empty = (
      <EmptyState icon="lens" title="No findings yet">
        <p>Results appear here after a project is scanned.</p>
      </EmptyState>
    );
  } else if (tab === 'dependencies' && !dependencyFiltered(filters.get)) {
    empty = read > 0 ? (
      <EmptyState icon="crate" title="Nothing flagged">
        <p>
          {plural(read, 'dependency was', 'dependencies were')} read and none is flagged. A project whose scan
          failed or was incomplete may hold more.
        </p>
      </EmptyState>
    ) : (
      <EmptyState icon="crate" title="No dependencies listed">
        <p>Dependencies appear here after a project is scanned.</p>
      </EmptyState>
    );
  }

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
            <DependencyFilters query={dependencySelection} />
          )}
        </div>

        {list.error && <LoadError message={list.error} onRetry={list.reload} />}

        {!data ? (
          !list.error && <Loading>Loading...</Loading>
        ) : data.total === 0 ? (
          empty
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
              <DependencyTable dependencies={dependencies.data!.dependencies} showProject onChanged={refresh} />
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
