import { useState } from 'react';
import { download } from '../lib/download';
import {
  CATEGORIES, DEPENDENCY_SOURCES, ECOSYSTEMS, SEVERITIES, capitalize, errorMessage, withQuery,
} from '../lib/format';
import { useFilters } from '../lib/hooks';
import { useToast } from './Toast';
import { Select } from './ui';

/** The filters and export buttons of a dependency list, for its toolbar. */
export default function DependencyFilters({ query }: {
  /** What the list is showing; an export holds every match, not one page. */
  query: Record<string, string | number | boolean>;
}) {
  const filters = useFilters();
  const { addToast } = useToast();
  const [exporting, setExporting] = useState(false);

  const save = async (format: 'csv' | 'json') => {
    setExporting(true);
    try {
      await download(withQuery('/dependencies/export', { ...query, format }), `dependencies.${format}`);
    } catch (err) {
      addToast(errorMessage(err, 'Failed to export'), 'error');
    } finally {
      setExporting(false);
    }
  };

  const checkbox = (key: string, on: string, label: string) => (
    <label className="check">
      <input type="checkbox" checked={filters.get(key) === on}
        onChange={(e) => filters.set(key, e.target.checked ? on : '')} />
      {label}
    </label>
  );

  return (
    <>
      <Select label="Severity" value={filters.get('risk')} onChange={(v) => filters.set('risk', v)}
        options={[['', 'Any severity'], ...SEVERITIES.map((s): [string, string] => [s, capitalize(s)])]} />
      <Select label="Reason" value={filters.get('category')} onChange={(v) => filters.set('category', v)}
        options={[['', 'Any reason'], ...CATEGORIES]} />
      <Select label="Ecosystem" value={filters.get('ecosystem')} onChange={(v) => filters.set('ecosystem', v)}
        options={[['', 'All ecosystems'], ...ECOSYSTEMS]} />
      <Select label="Source" value={filters.get('source')} onChange={(v) => filters.set('source', v)}
        options={[['', 'Any source'], ...DEPENDENCY_SOURCES]} />
      <Select label="Declared" value={filters.get('direct')} onChange={(v) => filters.set('direct', v)}
        options={[['', 'Direct and transitive'], ['true', 'Direct only'], ['false', 'Transitive only']]} />
      {checkbox('show', 'all', 'Include unflagged')}
      {checkbox('malicious', 'true', 'Known malicious only')}
      <button type="button" className="btn-secondary" onClick={() => save('csv')} disabled={exporting}>
        Export CSV
      </button>
      <button type="button" className="btn-secondary" onClick={() => save('json')} disabled={exporting}>
        Export JSON
      </button>
    </>
  );
}
