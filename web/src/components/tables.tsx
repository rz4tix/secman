// The result tables, shared by the list pages and the project page. On narrow
// screens each row becomes a card, so every cell names itself in data-label.
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import {
  CATEGORIES, DEPENDENCY_SOURCES, ECOSYSTEMS, FINDING_TYPES, SOURCE_TYPES, formatDate, labelOf,
} from '../lib/format';
import { allowBlocked, choicesFor, newRule, presetChoice } from '../lib/rules';
import type { Dependency, ExternalSource, Finding } from '../lib/types';
import RuleDialog from './RuleDialog';
import { useToast } from './Toast';
import { FileLocation, Severity } from './ui';

/** Where a result was found: the project (on lists of many), file and branch. */
function Location({ project, projectURL, branch, path, line }: {
  project?: { id: number; name: string };
  projectURL: string;
  branch?: string;
  path: string | undefined;
  line?: number;
}) {
  return (
    <>
      {project && <Link className="cell-name" to={`/projects/${project.id}`}>{project.name}</Link>}
      <div><FileLocation projectURL={projectURL} branch={branch} path={path} line={line} /></div>
      {branch && <div className="cell-note">on {branch}</div>}
    </>
  );
}

function Description({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  if (text.length <= 160) return <div className="cell-note">{text}</div>;
  return (
    <div className="cell-note">
      {open ? text : `${text.slice(0, 150).trimEnd()}… `}
      <button type="button" className="link-button" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? ' Show less' : 'Show more'}
      </button>
    </div>
  );
}

export function FindingsTable({ findings, showProject }: { findings: Finding[]; showProject?: boolean }) {
  return (
    <div className="table-container">
      <table className="data-table stack">
        <thead>
          <tr><th>Severity</th><th className="col-wide">Finding</th><th>Location</th><th>Found</th></tr>
        </thead>
        <tbody>
          {findings.map((f) => (
            <tr key={f.id}>
              <td data-label="Severity"><Severity level={f.severity} /></td>
              <td data-label="Finding" className="col-wide">
                <div className="cell-name">{f.title}</div>
                <div className="cell-kind">
                  {labelOf(FINDING_TYPES, f.type)}
                  {f.status !== 'open' && `, marked ${f.status.replace(/_/g, ' ')}`}
                </div>
                <Description text={f.description} />
              </td>
              <td data-label="Location">
                <Location
                  project={showProject ? { id: f.project_id, name: f.project_name } : undefined}
                  projectURL={f.project_web_url} branch={f.branch} path={f.file_path} line={f.line_number}
                />
              </td>
              <td data-label="Found" className="date">{formatDate(f.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function DependencyTable({ dependencies, showProject, onChanged }: {
  dependencies: Dependency[];
  showProject?: boolean;
  /** Called after a rule is saved, which judges the stored results again. */
  onChanged: () => void;
}) {
  const isAdmin = useAuth().user?.role === 'admin';
  const { addToast } = useToast();
  const [ruling, setRuling] = useState<{ finding: Dependency; action: 'allow' | 'deny' } | null>(null);
  const choices = ruling ? choicesFor(ruling.finding, ruling.action) : [];
  const preset = ruling ? presetChoice(ruling.finding, ruling.action, choices) : undefined;

  return (
    <div className="table-container">
      <table className="data-table stack">
        <thead>
          <tr>
            <th>Severity</th><th>Package</th><th>Version</th><th>Source</th><th>File</th>
            <th className="col-reason">Reason</th>
          </tr>
        </thead>
        <tbody>
          {dependencies.map((d) => {
            const blocked = allowBlocked(d);
            const flagged = d.severity !== 'info';
            return (
              <tr key={d.id} className={d.severity === 'critical' ? 'row-danger' : undefined}>
                <td data-label="Severity"><Severity level={d.severity} /></td>
                <td data-label="Package">
                  <code className="package">{d.name}</code>
                  <div className="cell-note">
                    {labelOf(ECOSYSTEMS, d.ecosystem)}, {d.direct ? 'direct' : 'transitive'}
                    {d.scope && d.scope !== 'runtime' && `, ${d.scope}`}
                  </div>
                </td>
                <td data-label="Version">
                  {d.version
                    ? <code className="package">{d.version}</code>
                    : <span className="muted">{d.source_type === 'registry' ? 'Not pinned' : '—'}</span>}
                  {d.spec && d.spec !== d.version && <div className="cell-note">declared {d.spec}</div>}
                </td>
                <td data-label="Source">
                  {labelOf(DEPENDENCY_SOURCES, d.source_type)}
                  {/* Text, not links: these addresses come from repository files. */}
                  {d.source_url && <div className="cell-url">{d.source_url}</div>}
                  {d.extra_sources.map((source) => <div key={source} className="cell-url">also {source}</div>)}
                </td>
                <td data-label="File">
                  <Location
                    project={showProject ? { id: d.project_id, name: d.project_name } : undefined}
                    projectURL={d.project_web_url} branch={d.branch} path={d.file_path} line={d.line_number}
                  />
                </td>
                <td data-label="Reason" className="col-reason">
                  <div className="cell-name">{labelOf(CATEGORIES, d.category)}</div>
                  <Description text={d.reason} />
                  {d.advisories.map((a) => (
                    <div key={a.id} className="cell-note">
                      <a href={`https://osv.dev/vulnerability/${encodeURIComponent(a.id)}`}
                        target="_blank" rel="noopener noreferrer">{a.id}</a>
                      {!a.confirmed && ', version not confirmed'}
                    </div>
                  ))}
                  {d.rule_id > 0 && <div className="cell-note">Decided by rule #{d.rule_id}</div>}
                  {isAdmin && (
                    <>
                      <div className="cell-actions cell-decide">
                        {flagged && !blocked && (
                          <button type="button" className="btn-sm btn-edit"
                            onClick={() => setRuling({ finding: d, action: 'allow' })}>
                            Allow
                          </button>
                        )}
                        {d.category !== 'denied' && (
                          <button type="button" className="btn-sm btn-delete"
                            onClick={() => setRuling({ finding: d, action: 'deny' })}>
                            Deny
                          </button>
                        )}
                      </div>
                      {flagged && blocked && <div className="cell-note">{blocked}</div>}
                    </>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>

      {ruling && choices.length > 0 && (
        <RuleDialog
          title={`${ruling.action === 'allow' ? 'Allow' : 'Deny'} ${ruling.finding.name}`}
          initial={{
            ...newRule,
            action: ruling.action,
            project_id: ruling.finding.project_id,
            ...(preset && {
              ecosystem: preset.ecosystem, match_type: preset.match_type,
              value: preset.value, version: preset.version,
            }),
          }}
          choices={choices}
          projects={[{ id: ruling.finding.project_id, name: `Only ${ruling.finding.project_name}` }]}
          onClose={() => setRuling(null)}
          onSaved={() => {
            setRuling(null);
            addToast('Rule saved and applied to stored results', 'success');
            onChanged();
          }}
        />
      )}
    </div>
  );
}

export function SourcesTable({ sources, showProject }: { sources: ExternalSource[]; showProject?: boolean }) {
  return (
    <div className="table-container">
      <table className="data-table stack">
        <thead>
          <tr>
            <th>Risk</th><th>Source</th><th className="col-wide">Why it is listed</th>
            <th>Location</th><th>Found</th>
          </tr>
        </thead>
        <tbody>
          {sources.map((s) => (
            <tr key={s.id}>
              <td data-label="Risk"><Severity level={s.risk_level} /></td>
              <td data-label="Source">
                <code className="package">{s.source_url}</code>
                <div className="cell-note">
                  {labelOf(SOURCE_TYPES, s.source_type)}
                  {s.owner && `, owner ${s.owner}`}
                </div>
              </td>
              <td data-label="Why it is listed" className="col-wide">{s.risk_reason}</td>
              <td data-label="Location">
                <Location
                  project={showProject ? { id: s.project_id, name: s.project_name } : undefined}
                  projectURL={s.project_web_url} branch={s.branch} path={s.file_path} line={s.line_number}
                />
              </td>
              <td data-label="Found" className="date">{formatDate(s.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
