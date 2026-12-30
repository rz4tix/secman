// The small parts every page is built from.
import { useEffect, type KeyboardEvent, type ReactNode } from 'react';
import { capitalize, fileURL, statusLabel } from '../lib/format';
import PixelIcon, { type IconName } from './PixelIcon';

export function PageHeader({ title, subtitle, back, badge, actions }: {
  title: string;
  subtitle?: ReactNode;
  back?: ReactNode;
  badge?: ReactNode;
  actions?: ReactNode;
}) {
  useEffect(() => {
    document.title = `${title} - SecMan`;
  }, [title]);

  return (
    <header className="page-header">
      <div className="page-title">
        {back}
        <div className="page-title-row">
          <h1>{title}</h1>
          {badge}
        </div>
        {subtitle && <p>{subtitle}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

/** A severity or risk level. */
export function Severity({ level }: { level: string }) {
  return <span className={`stamp sev-${level}`}>{capitalize(level)}</span>;
}

export function ScanStatus({ status }: { status: string }) {
  return <span className={`stamp status-${status}`}>{statusLabel(status)}</span>;
}

// Only a completed scan with nothing found may look clean, so every other
// outcome says what it could not tell.
const SCAN_NOTICES: Record<string, string> = {
  never: 'This project has not been scanned, so nothing is known about it yet.',
  partial: 'The latest scan is incomplete: some files, lookups or branches were not checked, so results may be '
    + 'missing. Scan history says which.',
  failed: 'The latest scan failed, so results may be old or missing. Scan history has the reason.',
  cancelled: 'The latest scan was cancelled before it finished.',
  skipped: 'The latest scan was skipped, so nothing new is known.',
  no_manifests: 'No supported dependency manifest or lockfile was found, so no dependencies were checked.',
  skipped_empty: 'The repository has no files on the scanned branch, so there was nothing to check.',
};

export function ScanNotice({ status }: { status: string }) {
  const text = SCAN_NOTICES[status];
  return text ? <p className={`scan-notice notice-${status}`} role="status">{text}</p> : null;
}

export function Loading({ children }: { children: ReactNode }) {
  return (
    <div className="page-loading" role="status">
      <div className="spinner" />
      <p>{children}</p>
    </div>
  );
}

export function EmptyState({ icon, title, children }: { icon: IconName; title: string; children?: ReactNode }) {
  return (
    <div className="empty-state">
      <div className="empty-icon"><PixelIcon name={icon} size={44} /></div>
      <h3>{title}</h3>
      {children}
    </div>
  );
}

export function LoadError({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="load-error" role="alert">
      <span>{message}</span>
      <button type="button" className="btn-sm btn-edit" onClick={onRetry}>Try again</button>
    </div>
  );
}

export function Tabs<T extends string>({ label, tabs, active, onChange }: {
  label: string;
  tabs: { id: T; label: string; count?: number }[];
  active: T;
  onChange: (id: T) => void;
}) {
  // Arrow keys move between tabs, as they do in other tab lists.
  const move = (event: KeyboardEvent<HTMLDivElement>) => {
    const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0;
    if (!step) return;
    event.preventDefault();
    const index = tabs.findIndex((tab) => tab.id === active);
    const next = (index + step + tabs.length) % tabs.length;
    onChange(tabs[next].id);
    (event.currentTarget.children[next] as HTMLElement).focus();
  };

  return (
    <div className="tabs" role="tablist" aria-label={label} onKeyDown={move}>
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          className="tab"
          aria-selected={tab.id === active}
          tabIndex={tab.id === active ? 0 : -1}
          onClick={() => onChange(tab.id)}
        >
          {tab.label}
          {tab.count !== undefined && <span className="tab-count">{tab.count}</span>}
        </button>
      ))}
    </div>
  );
}

/** A file and line, linked to GitLab when the project has a web address. */
export function FileLocation({ projectURL, branch, path, line }: {
  projectURL: string;
  branch?: string;
  path?: string;
  line?: number;
}) {
  if (!path) return <span className="muted">—</span>;
  const text = line && line > 0 ? `${path}:${line}` : path;
  const href = fileURL(projectURL, branch, path, line);
  if (!href) return <code className="file">{text}</code>;
  return (
    <a className="file" href={href} target="_blank" rel="noopener noreferrer" title="Open in GitLab">
      {text}
    </a>
  );
}

export function SearchBox({ label, value, onChange }: {
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <input
      type="search"
      className="control search"
      aria-label={label}
      placeholder={label}
      value={value}
      onChange={(e) => onChange(e.target.value)}
    />
  );
}

export function Select({ label, value, onChange, options }: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: readonly (readonly [string, string])[];
}) {
  return (
    <select className="control" aria-label={label} value={value} onChange={(e) => onChange(e.target.value)}>
      {options.map(([key, text]) => <option key={key} value={key}>{text}</option>)}
    </select>
  );
}
