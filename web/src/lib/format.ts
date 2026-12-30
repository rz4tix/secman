import axios from 'axios';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;

export const ECOSYSTEMS: [string, string][] = [
  ['npm', 'npm'], ['pip', 'PyPI'], ['go', 'Go'], ['maven', 'Maven and Gradle'], ['nuget', 'NuGet'],
  ['cargo', 'Cargo'], ['rubygems', 'RubyGems'], ['composer', 'Composer'], ['git', 'Git submodules'],
];

/** Where a dependency comes from. */
export const DEPENDENCY_SOURCES: [string, string][] = [
  ['registry', 'Package registry'], ['git', 'Git repository'], ['url', 'Direct address'],
  ['path', 'Folder or file'], ['workspace', 'Workspace package'], ['unknown', 'Unknown source'],
];

/** Why a dependency has its severity. */
export const CATEGORIES: [string, string][] = [
  ['malicious', 'Known malicious'], ['denied', 'Denied by a rule'],
  ['dependency_confusion', 'Dependency confusion'], ['unapproved_registry', 'Unapproved registry'],
  ['not_found', 'Not in the registry'], ['local_outside_repo', 'Folder outside the repository'],
  ['direct_source', 'Direct source'], ['ambiguous_source', 'Unclear source'],
  ['possibly_malicious', 'Possibly malicious'], ['not_allowed', 'Not allowed in strict mode'],
  ['unknown', 'Could not be checked'], ['official', 'Public registry'], ['approved', 'Approved'],
  ['local', 'Part of the repository'],
];

/** What an allow or deny rule is compared with. */
export const MATCH_TYPES: [string, string][] = [
  ['package_exact', 'Package name'], ['package_glob', 'Package name pattern'],
  ['registry_host', 'Registry host'], ['url_prefix', 'Address prefix'], ['git_owner', 'Git owner'],
  ['advisory', 'Advisory exception'],
];

export const SOURCE_TYPES: [string, string][] = [
  ['git_direct', 'Direct git source'], ['git_indirect', 'Resolved through git'],
  ['registry', 'Package registry'], ['docker', 'Container image'],
  ['script_download', 'Downloaded script'], ['ci_include', 'CI include'],
];

export const FINDING_TYPES: [string, string][] = [
  ['hardcoded_secret', 'Hardcoded secret'], ['vulnerable_dependency', 'Vulnerable dependency'],
  ['missing_encryption', 'Missing encryption'], ['misconfiguration', 'Misconfiguration'],
];

const STATUS_LABELS: Record<string, string> = {
  completed: 'Scanned', scanning: 'Scanning', pending: 'Queued', failed: 'Failed',
  cancelled: 'Cancelled', skipped: 'Skipped', never: 'Not scanned',
  partial: 'Incomplete', no_manifests: 'No manifests', skipped_empty: 'Empty repository',
};

export const capitalize = (word: string) => word.charAt(0).toUpperCase() + word.slice(1);

export const statusLabel = (status: string) => STATUS_LABELS[status] ?? capitalize(status);

export const labelOf = (options: [string, string][], value: string) =>
  options.find(([key]) => key === value)?.[1] ?? value.replace(/_/g, ' ');

export const isActive = (status: string) => status === 'pending' || status === 'scanning';

export const plural = (count: number, one: string, many = `${one}s`) =>
  `${count} ${count === 1 ? one : many}`;

const dateTime = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit',
});
const dateOnly = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });

export const formatDateTime = (value?: string | null, empty = 'Never') =>
  value ? dateTime.format(new Date(value)) : empty;

export const formatDate = (value?: string | null) => (value ? dateOnly.format(new Date(value)) : '—');

/** Project addresses come from GitLab, so only web addresses become links. */
export const webURL = (value?: string) => (value && /^https?:\/\//i.test(value) ? value : null);

const encodePath = (path: string) => path.split('/').map(encodeURIComponent).join('/');

/** The page in GitLab that shows one line of a scanned file. */
export function fileURL(projectURL: string, branch: string | undefined, path: string, line?: number) {
  const base = webURL(projectURL);
  if (!base || !path) return null;
  const anchor = line && line > 0 ? `#L${line}` : '';
  return `${base.replace(/\/+$/, '')}/-/blob/${encodePath(branch || 'HEAD')}/${encodePath(path)}${anchor}`;
}

/** What to tell the user when a request fails. */
export function errorMessage(error: unknown, fallback: string): string {
  if (!axios.isAxiosError(error)) return fallback;
  if (!error.response) return 'Could not reach the server. Check your connection and try again.';
  return error.response.data?.error || fallback;
}

/** `path` with the filters that have a value. */
export function withQuery(path: string, filters: Record<string, string | number | boolean>) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== '' && value !== false) params.set(key, String(value));
  }
  const text = params.toString();
  return text ? `${path}?${text}` : path;
}
