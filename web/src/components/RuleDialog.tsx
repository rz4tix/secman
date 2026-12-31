import { useRef, useState } from 'react';
import api from '../api/client';
import { ECOSYSTEMS, MATCH_TYPES, errorMessage } from '../lib/format';
import { draftOf, type RuleChoice, type RuleDraft } from '../lib/rules';
import Modal from './Modal';

const HINTS: Record<string, string> = {
  package_exact: 'An exact package name, such as lodash or @myorg/utils',
  package_glob: 'A pattern with *, such as @myorg/*',
  registry_host: 'A host name, such as npm.example.com',
  url_prefix: 'The start of an address, such as https://git.example.com/group',
  git_owner: 'A host and an owner, such as github.com/myorg',
  advisory: 'An advisory ID, such as MAL-2024-1234',
};

const pad = (n: number) => String(n).padStart(2, '0');

// The form a datetime-local input takes, in the reader's own time zone.
function localTime(value: string | null) {
  if (!value) return '';
  const d = new Date(value);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** Adds or changes an allow or deny rule. */
export default function RuleDialog({ title, initial, ruleID, projects, choices, onClose, onSaved }: {
  title: string;
  initial: RuleDraft;
  /** Set when an existing rule is changed. */
  ruleID?: number;
  /** The projects a rule can be limited to. */
  projects: { id: number; name: string }[];
  /** What the rule could match, when it starts from a finding. */
  choices?: RuleChoice[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState(initial);
  // -1 until the admin picks, when nothing was filled in.
  const [choice, setChoice] = useState(initial.value ? 0 : -1);
  const [expires, setExpires] = useState(() => localTime(initial.expires_at));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const expiry = useRef<HTMLInputElement>(null);
  const change = (part: Partial<RuleDraft>) => setDraft((previous) => ({ ...previous, ...part }));
  const unpicked = choices !== undefined && choice < 0;

  const choose = (index: number) => {
    const { ecosystem, match_type, value, version } = choices![index];
    setChoice(index);
    change({ ecosystem, match_type, value, version });
  };

  const save = async () => {
    if (unpicked) {
      setError('Choose what the rule covers');
      return;
    }
    if (!draft.value.trim() || !draft.reason.trim()) {
      setError('Enter what the rule matches and why');
      return;
    }
    // A half-typed date reads as empty, which would save a rule that never expires.
    if (expiry.current?.validity.badInput) {
      setError('Enter a complete expiry date and time, or clear the field');
      return;
    }
    setBusy(true);
    setError('');
    const body = { ...draftOf(draft), expires_at: expires ? new Date(expires).toISOString() : null };
    try {
      if (ruleID) await api.put(`/policy/rules/${ruleID}`, body);
      else await api.post('/policy/rules', body);
      onSaved();
    } catch (err) {
      setError(errorMessage(err, 'Failed to save the rule'));
      setBusy(false);
    }
  };

  return (
    <Modal title={title} onClose={onClose} onSubmit={save} busy={busy} error={error}
      submitLabel={busy ? 'Saving...' : 'Save rule'}>
      {choices ? (
        <div className="field">
          <label htmlFor="rule-choice">What it covers</label>
          <select id="rule-choice" value={choice} onChange={(e) => choose(Number(e.target.value))}>
            {!initial.value && <option value={-1} disabled>Choose one</option>}
            {choices.map((c, index) => <option key={c.label} value={index}>{c.label}</option>)}
          </select>
        </div>
      ) : (
        <>
          <div className="field">
            <label htmlFor="rule-action">Action</label>
            <select id="rule-action" value={draft.action}
              onChange={(e) => change({ action: e.target.value as RuleDraft['action'] })}>
              <option value="allow">Allow</option>
              <option value="deny">Deny</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="rule-match">Match by</label>
            <select id="rule-match" value={draft.match_type} onChange={(e) => change({ match_type: e.target.value })}>
              {MATCH_TYPES.map(([key, text]) => <option key={key} value={key}>{text}</option>)}
            </select>
          </div>
        </>
      )}

      <div className="field">
        <label htmlFor="rule-value">Value</label>
        <input id="rule-value" value={draft.value} disabled={unpicked}
          onChange={(e) => change({ value: e.target.value })} />
        {!unpicked && <span className="field-help">{HINTS[draft.match_type]}</span>}
      </div>
      <div className="field-row">
        <div className="field">
          <label htmlFor="rule-ecosystem">Ecosystem</label>
          <select id="rule-ecosystem" value={draft.ecosystem} onChange={(e) => change({ ecosystem: e.target.value })}>
            <option value="">Every ecosystem</option>
            {ECOSYSTEMS.map(([key, text]) => <option key={key} value={key}>{text}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="rule-version">Version</label>
          <input id="rule-version" value={draft.version} placeholder="Every version"
            onChange={(e) => change({ version: e.target.value })} />
        </div>
      </div>
      <div className="field">
        <label htmlFor="rule-project">Applies to</label>
        <select id="rule-project" value={draft.project_id}
          onChange={(e) => change({ project_id: Number(e.target.value) })}>
          <option value={0}>Every project</option>
          {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
      </div>
      <div className="field">
        <label htmlFor="rule-reason">Reason</label>
        <textarea id="rule-reason" rows={3} value={draft.reason} onChange={(e) => change({ reason: e.target.value })} />
      </div>
      <div className="field">
        <label htmlFor="rule-expires">Expires (optional)</label>
        <input id="rule-expires" ref={expiry} type="datetime-local" value={expires}
          onChange={(e) => setExpires(e.target.value)} />
      </div>
      {!choices && (
        <div className="field-checkbox">
          <label>
            <input type="checkbox" checked={draft.enabled} onChange={(e) => change({ enabled: e.target.checked })} />
            Enabled
          </label>
        </div>
      )}
      <p className="field-help">
        A deny rule wins over every allow rule. An allow rule has to cover every place a package can be fetched from.
      </p>
    </Modal>
  );
}
