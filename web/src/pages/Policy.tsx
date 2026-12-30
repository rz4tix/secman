import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import api from '../api/client';
import RuleDialog from '../components/RuleDialog';
import { useToast } from '../components/Toast';
import { EmptyState, LoadError, Loading, PageHeader, Tabs } from '../components/ui';
import { ECOSYSTEMS, MATCH_TYPES, errorMessage, formatDate, formatDateTime, labelOf } from '../lib/format';
import { useApi, useFilters } from '../lib/hooks';
import { draftOf, newRule, type RuleDraft } from '../lib/rules';
import type { AuditEntry, InternalPackage, Policy as PolicyData, PolicyRule, Project } from '../lib/types';

const MODES: [PolicyData['mode'], string, string][] = [
  ['monitor', 'Monitor', 'flag the dependencies whose source looks risky.'],
  ['strict', 'Strict', 'also flag everything that no rule or trusted host allows.'],
];

const ACTIONS: [string, string][] = [
  ['rule.create', 'Rule added'], ['rule.update', 'Rule changed'], ['rule.delete', 'Rule deleted'],
  ['internal.create', 'Internal package added'], ['internal.delete', 'Internal package removed'],
  ['mode.set', 'Mode changed'], ['trusted_host.add', 'Trusted host added'],
  ['trusted_host.delete', 'Trusted host removed'],
];

export default function Policy() {
  const filters = useFilters();
  const requested = filters.get('tab');
  const tab = requested === 'internal' || requested === 'log' ? requested : 'rules';
  const policy = useApi<PolicyData>('/policy');
  const data = policy.data;

  return (
    <div className="page">
      <PageHeader title="Policy" subtitle="What is allowed and what is denied among the dependencies of your projects" />
      {policy.error && <LoadError message={policy.error} onRetry={policy.reload} />}

      {!data ? (
        !policy.error && <Loading>Loading the policy...</Loading>
      ) : (
        <>
          <ModeChoice mode={data.mode} onChanged={policy.reload} />
          <Tabs
            label="Policy"
            active={tab}
            onChange={(next) => filters.set('tab', next === 'rules' ? '' : next)}
            tabs={[
              { id: 'rules', label: 'Rules', count: data.rules.length },
              { id: 'internal', label: 'Internal packages', count: data.internal_packages.length },
              { id: 'log', label: 'Change log' },
            ]}
          />
          <div role="tabpanel">
            {tab === 'rules' && <Rules rules={data.rules} onChanged={policy.reload} />}
            {tab === 'internal' && <InternalPackages list={data.internal_packages} onChanged={policy.reload} />}
            {tab === 'log' && <ChangeLog />}
          </div>
        </>
      )}
    </div>
  );
}

function ModeChoice({ mode, onChanged }: { mode: PolicyData['mode']; onChanged: () => Promise<void> }) {
  const { addToast } = useToast();
  const [saving, setSaving] = useState(false);

  const choose = async (next: PolicyData['mode']) => {
    setSaving(true);
    try {
      await api.put('/policy/mode', { mode: next });
      addToast(next === 'strict' ? 'Strict mode is on' : 'Monitor mode is on', 'success');
    } catch (err) {
      addToast(errorMessage(err, 'Failed to change the mode'), 'error');
    } finally {
      await onChanged();
      setSaving(false);
    }
  };

  return (
    <section className="card">
      <h2 id="mode-title">Mode</h2>
      <div className="mode-options" role="radiogroup" aria-labelledby="mode-title">
        {MODES.map(([key, name, what]) => (
          <label key={key} className="check">
            <input type="radio" name="mode" checked={mode === key} disabled={saving} onChange={() => choose(key)} />
            <span><strong>{name}:</strong> {what}</span>
          </label>
        ))}
      </div>
      <p className="form-help">
        A dependency is judged in this order: deny rules, reports of malicious packages, internal names on a public
        registry, allow rules of the project, global allow rules and{' '}
        <Link to="/external-sources?tab=hosts">trusted hosts</Link>, then the source itself. A change applies to stored
        results at once, without a new scan.
      </p>
    </section>
  );
}

function Rules({ rules, onChanged }: { rules: PolicyRule[]; onChanged: () => Promise<void> }) {
  const { addToast } = useToast();
  const projects = useApi<Project[]>('/projects');
  const [editing, setEditing] = useState<{ draft: RuleDraft; id?: number } | null>(null);
  const [now] = useState(() => Date.now());

  const toggle = async (rule: PolicyRule) => {
    try {
      await api.put(`/policy/rules/${rule.id}`, { ...draftOf(rule), enabled: !rule.enabled });
      addToast(rule.enabled ? 'Rule disabled' : 'Rule enabled', 'success');
    } catch (err) {
      addToast(errorMessage(err, 'Failed to change the rule'), 'error');
    }
    onChanged();
  };

  const remove = async (rule: PolicyRule) => {
    if (!confirm(`Delete the ${rule.action} rule for ${rule.value}?`)) return;
    try {
      await api.delete(`/policy/rules/${rule.id}`);
      addToast('Rule deleted', 'success');
    } catch (err) {
      addToast(errorMessage(err, 'Failed to delete the rule'), 'error');
    }
    onChanged();
  };

  return (
    <>
      <div className="toolbar">
        <button type="button" className="btn-primary" onClick={() => setEditing({ draft: newRule })}>Add rule</button>
      </div>

      {rules.length === 0 ? (
        <EmptyState icon="shield" title="No rules yet">
          <p>Add one here, or choose Allow or Deny on a dependency.</p>
        </EmptyState>
      ) : (
        <div className="table-container">
          <table className="data-table stack">
            <thead>
              <tr>
                <th>Rule</th><th className="col-wide">Matches</th><th>Applies to</th><th>Reason</th>
                <th>Expires</th><th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((rule) => {
                const expired = !!rule.expires_at && new Date(rule.expires_at).getTime() <= now;
                return (
                  <tr key={rule.id} className={!rule.enabled || expired ? 'row-off' : undefined}>
                    <td data-label="Rule">
                      <span className={`stamp rule-${rule.action}`}>{rule.action === 'allow' ? 'Allow' : 'Deny'}</span>
                      <div className="cell-note">
                        #{rule.id}{expired ? ', expired' : !rule.enabled && ', disabled'}
                      </div>
                    </td>
                    <td data-label="Matches" className="col-wide">
                      <div>{labelOf(MATCH_TYPES, rule.match_type)}</div>
                      <code className="package">{rule.value}</code>
                      <div className="cell-note">
                        {rule.ecosystem ? labelOf(ECOSYSTEMS, rule.ecosystem) : 'Every ecosystem'},{' '}
                        {rule.version ? `version ${rule.version}` : 'every version'}
                      </div>
                    </td>
                    <td data-label="Applies to">
                      {rule.project_id ? rule.project_name || `Project ${rule.project_id}` : 'Every project'}
                    </td>
                    <td data-label="Reason">
                      {rule.reason}
                      <div className="cell-note">{rule.created_by}, {formatDate(rule.created_at)}</div>
                    </td>
                    <td data-label="Expires" className="date">{formatDateTime(rule.expires_at)}</td>
                    <td data-label="Actions">
                      <div className="cell-actions">
                        <button type="button" className="btn-sm btn-edit"
                          onClick={() => setEditing({ draft: draftOf(rule), id: rule.id })}>
                          Edit
                        </button>
                        {!expired && (
                          <button type="button" className="btn-sm btn-edit" onClick={() => toggle(rule)}>
                            {rule.enabled ? 'Disable' : 'Enable'}
                          </button>
                        )}
                        <button type="button" className="btn-sm btn-delete" onClick={() => remove(rule)}>Delete</button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {editing && (
        <RuleDialog
          title={editing.id ? `Change rule #${editing.id}` : 'Add a rule'}
          initial={editing.draft}
          ruleID={editing.id}
          projects={(projects.data ?? []).map((p) => ({ id: p.id, name: p.path_with_namespace }))}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            addToast('Rule saved and applied to stored results', 'success');
            onChanged();
          }}
        />
      )}
    </>
  );
}

function InternalPackages({ list, onChanged }: { list: InternalPackage[]; onChanged: () => Promise<void> }) {
  const { addToast } = useToast();
  const [ecosystem, setEcosystem] = useState('');
  const [pattern, setPattern] = useState('');
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const add = async (event: FormEvent) => {
    event.preventDefault();
    if (!pattern.trim()) {
      setError('Enter a package name or a pattern such as @myorg/*');
      return;
    }
    setSaving(true);
    setError('');
    try {
      await api.post('/policy/internal-packages', { ecosystem, pattern, note });
      addToast(`${pattern.trim()} is now treated as internal`, 'success');
      setPattern('');
      setNote('');
      onChanged();
    } catch (err) {
      setError(errorMessage(err, 'Failed to add the pattern'));
    } finally {
      setSaving(false);
    }
  };

  const remove = async (entry: InternalPackage) => {
    if (!confirm(`Stop treating ${entry.pattern} as internal? Its names may then be sent to outside services.`)) return;
    try {
      await api.delete(`/policy/internal-packages/${entry.id}`);
      addToast(`${entry.pattern} is no longer treated as internal`, 'success');
    } catch (err) {
      addToast(errorMessage(err, 'Failed to remove the pattern'), 'error');
    }
    onChanged();
  };

  return (
    <>
      <p className="form-help">
        Names that belong to your organization. They are never sent to outside services, and one that is fetched from
        a public registry is flagged as dependency confusion.
      </p>

      <form className="card host-form" onSubmit={add} noValidate>
        <div className="field">
          <label htmlFor="pattern">Name or pattern</label>
          <input id="pattern" value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder="@myorg/*" />
        </div>
        <div className="field">
          <label htmlFor="pattern-ecosystem">Ecosystem</label>
          <select id="pattern-ecosystem" value={ecosystem} onChange={(e) => setEcosystem(e.target.value)}>
            <option value="">Every ecosystem</option>
            {ECOSYSTEMS.map(([key, text]) => <option key={key} value={key}>{text}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="pattern-note">Note (optional)</label>
          <input id="pattern-note" value={note} onChange={(e) => setNote(e.target.value)} />
        </div>
        <button type="submit" className="btn-primary" disabled={saving}>{saving ? 'Adding...' : 'Add pattern'}</button>
        {error && <p className="form-error" role="alert">{error}</p>}
      </form>

      {list.length === 0 ? (
        <EmptyState icon="crate" title="No internal packages">
          <p>Add the names your organization publishes, so that they stay private.</p>
        </EmptyState>
      ) : (
        <div className="table-container">
          <table className="data-table stack">
            <thead>
              <tr><th className="col-wide">Name or pattern</th><th>Ecosystem</th><th>Note</th><th>Added</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {list.map((entry) => (
                <tr key={entry.id}>
                  <td data-label="Name or pattern" className="col-wide"><code className="package">{entry.pattern}</code></td>
                  <td data-label="Ecosystem">{entry.ecosystem ? labelOf(ECOSYSTEMS, entry.ecosystem) : 'Every ecosystem'}</td>
                  <td data-label="Note">{entry.note || <span className="muted">—</span>}</td>
                  <td data-label="Added" className="date">{formatDate(entry.created_at)}</td>
                  <td data-label="Actions">
                    <button type="button" className="btn-sm btn-delete" onClick={() => remove(entry)}>Remove</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function ChangeLog() {
  const log = useApi<AuditEntry[]>('/policy/audit');

  if (!log.data) {
    return log.error
      ? <LoadError message={log.error} onRetry={log.reload} />
      : <Loading>Loading...</Loading>;
  }
  if (log.data.length === 0) {
    return (
      <EmptyState icon="star" title="No changes yet">
        <p>Every change of the policy is recorded here.</p>
      </EmptyState>
    );
  }
  return (
    <div className="table-container">
      <table className="data-table stack">
        <thead>
          <tr><th>When</th><th>Who</th><th>Change</th><th className="col-wide">Details</th></tr>
        </thead>
        <tbody>
          {log.data.map((entry) => (
            <tr key={entry.id}>
              <td data-label="When" className="date">{formatDateTime(entry.created_at)}</td>
              <td data-label="Who">{entry.username}</td>
              <td data-label="Change">{labelOf(ACTIONS, entry.action)}</td>
              <td data-label="Details" className="col-wide">{entry.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
