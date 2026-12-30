// The result tables, shared by the list pages and the project page. On narrow
// screens each row becomes a card, so every cell names itself in data-label.
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ECOSYSTEMS, FINDING_TYPES, SOURCE_TYPES, formatDate, labelOf } from '../lib/format';
import type { Dependency, ExternalSource, Finding } from '../lib/types';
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

export function DependencyTable({ dependencies, showProject }: {
  dependencies: Dependency[];
  showProject?: boolean;
}) {
  return (
    <div className="table-container">
      <table className="data-table stack">
        <thead>
          <tr>
            <th>Risk</th><th>Package</th><th className="col-wide">Why it is flagged</th>
            <th>Location</th><th>Found</th>
          </tr>
        </thead>
        <tbody>
          {dependencies.map((d) => (
            <tr key={d.id} className={d.is_malicious ? 'row-danger' : undefined}>
              <td data-label="Risk"><Severity level={d.risk_level} /></td>
              <td data-label="Package">
                <code className="package">{d.dependency_name}</code>
                <div className="cell-note">
                  {labelOf(ECOSYSTEMS, d.dependency_type)}
                  {d.version_specified && `, version ${d.version_specified}`}
                </div>
                {d.is_malicious && <span className="stamp sev-critical">Known malicious</span>}
              </td>
              <td data-label="Why it is flagged" className="col-wide">
                {d.risk_reason}
                {d.is_malicious && d.known_malicious_match && (
                  <div className="cell-note">Matches the threat list entry {d.known_malicious_match}</div>
                )}
              </td>
              <td data-label="Location">
                <Location
                  project={showProject ? { id: d.project_id, name: d.project_name } : undefined}
                  projectURL={d.project_web_url} branch={d.branch} path={d.file_path} line={d.line_number}
                />
              </td>
              <td data-label="Found" className="date">{formatDate(d.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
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
