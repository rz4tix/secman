/** The query of the dependency list and its export, from the filters in the address. */
export function dependencyQuery(get: (key: string) => string, search: string) {
  const severity = get('risk');
  const category = get('category');
  return {
    severity,
    category,
    ecosystem: get('ecosystem'),
    source_type: get('source'),
    direct: get('direct'),
    // Rows that need no attention stay out unless they are asked for.
    flagged: !severity && !category && get('show') !== 'all',
    malicious_only: get('malicious') === 'true',
    q: search,
  };
}

/** Whether a filter hides rows, so that an empty list says nothing about them. */
export const dependencyFiltered = (get: (key: string) => string) =>
  ['q', 'risk', 'category', 'ecosystem', 'source', 'direct', 'malicious', 'branch'].some((key) => !!get(key));
