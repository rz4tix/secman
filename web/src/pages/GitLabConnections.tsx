import { useState, type FormEvent } from 'react';
import api from '../api/client';
import { useToast } from '../components/Toast';
import Modal from '../components/Modal';
import { EmptyState, LoadError, Loading, PageHeader } from '../components/ui';
import { errorMessage } from '../lib/format';
import { useApi } from '../lib/hooks';

interface Connection {
  id: number;
  name: string;
  url: string;
  verify_tls: boolean;
  page_size: number;
  max_retries: number;
}

export default function GitLabConnections() {
  const list = useApi<Connection[]>('/gitlab-connections');
  // The connection being edited, 'new' for a new one, or no dialog.
  const [editing, setEditing] = useState<Connection | 'new' | null>(null);
  const { addToast } = useToast();

  const connections = list.data ?? [];
  // The server reads from one connection: the first one that was added.
  const inUse = connections.length ? Math.min(...connections.map((c) => c.id)) : null;

  const remove = async (c: Connection) => {
    if (!confirm(`Delete the connection "${c.name}"?`)) return;
    try {
      await api.delete(`/gitlab-connections/${c.id}`);
      addToast(`Deleted ${c.name}`, 'success');
      list.reload();
    } catch (err) {
      addToast(errorMessage(err, 'Failed to delete the connection'), 'error');
    }
  };

  return (
    <div className="page">
      <PageHeader
        title="GitLab Connections"
        subtitle="The GitLab instance SecMan discovers and scans projects on"
        actions={<button type="button" className="btn-primary" onClick={() => setEditing('new')}>Add connection</button>}
      />

      <TestConnection />

      {list.error && <LoadError message={list.error} onRetry={list.reload} />}

      {!list.data ? (
        !list.error && <Loading>Loading connections...</Loading>
      ) : connections.length === 0 ? (
        <EmptyState icon="link" title="No GitLab connections">
          <p>Add your GitLab instance to start discovering projects.</p>
          <button type="button" className="btn-primary" onClick={() => setEditing('new')}>Add connection</button>
        </EmptyState>
      ) : (
        <>
          {connections.length > 1 && (
            <p className="form-help">
              SecMan uses one connection, the oldest. The others are stored but not used.
            </p>
          )}
          <div className="table-container">
            <table className="data-table stack">
              <thead>
                <tr>
                  <th>Name</th><th className="col-wide">URL</th><th>TLS check</th>
                  <th>Page size</th><th>Retries</th><th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {connections.map((c) => (
                  <tr key={c.id}>
                    <td data-label="Name">
                      <span className="cell-name">{c.name}</span>
                      {c.id === inUse && connections.length > 1 && <span className="stamp status-completed">In use</span>}
                    </td>
                    <td data-label="URL" className="col-wide"><code className="package">{c.url}</code></td>
                    <td data-label="TLS check">{c.verify_tls ? 'On' : <span className="error-text">Off</span>}</td>
                    <td data-label="Page size" className="date">{c.page_size}</td>
                    <td data-label="Retries" className="date">{c.max_retries}</td>
                    <td data-label="Actions">
                      <div className="cell-actions">
                        <button type="button" className="btn-sm btn-edit" onClick={() => setEditing(c)}>Edit</button>
                        <button type="button" className="btn-sm btn-delete" onClick={() => remove(c)}>Delete</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {editing && (
        <ConnectionForm
          connection={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={() => { setEditing(null); list.reload(); }}
        />
      )}
    </div>
  );
}

function ConnectionForm({ connection, onClose, onSaved }: {
  connection: Connection | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(connection?.name ?? '');
  const [url, setURL] = useState(connection?.url ?? '');
  const [token, setToken] = useState('');
  const [verifyTLS, setVerifyTLS] = useState(connection?.verify_tls ?? true);
  // Kept as text, so that a field can be emptied and 0 can be typed.
  const [pageSize, setPageSize] = useState(String(connection?.page_size ?? 100));
  const [retries, setRetries] = useState(String(connection?.max_retries ?? 3));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const { addToast } = useToast();

  const within = (value: string, min: number, max: number) =>
    /^\d+$/.test(value.trim()) && Number(value) >= min && Number(value) <= max;

  const save = async () => {
    const problem =
      !name.trim() || !url.trim() || (!connection && !token) ? 'Name, URL and token are required'
        : !within(pageSize, 1, 100) ? 'Page size must be a number from 1 to 100'
          : !within(retries, 0, 10) ? 'Retries must be a number from 0 to 10'
            : '';
    setError(problem);
    if (problem) return;

    setSaving(true);
    const body = {
      name: name.trim(), url: url.trim(), token, verify_tls: verifyTLS,
      page_size: Number(pageSize), max_retries: Number(retries),
    };
    try {
      if (connection) await api.put(`/gitlab-connections/${connection.id}`, body);
      else await api.post('/gitlab-connections', body);
      addToast(connection ? `Saved ${body.name}` : `Added ${body.name}`, 'success');
      onSaved();
    } catch (err) {
      setError(errorMessage(err, 'Failed to save the connection'));
      setSaving(false);
    }
  };

  return (
    <Modal
      title={connection ? 'Edit connection' : 'New connection'}
      onClose={onClose}
      onSubmit={save}
      submitLabel={saving ? 'Saving...' : connection ? 'Save' : 'Add'}
      busy={saving}
      error={error}
    >
      <div className="field">
        <label htmlFor="connection-name">Name</label>
        <input id="connection-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Company GitLab" />
      </div>
      <div className="field">
        <label htmlFor="connection-url">URL</label>
        <input id="connection-url" type="url" value={url} onChange={(e) => setURL(e.target.value)} placeholder="https://gitlab.example.com" />
      </div>
      <div className="field">
        <label htmlFor="connection-token">Access token</label>
        <input id="connection-token" type="password" autoComplete="new-password" value={token}
          onChange={(e) => setToken(e.target.value)} placeholder="Personal access token" />
        {connection && (
          <span className="field-help">
            Leave blank to keep the current token. Changing the URL or turning off the TLS check needs it again.
          </span>
        )}
      </div>
      <div className="field-row">
        <div className="field">
          <label htmlFor="connection-page-size">Page size</label>
          <input id="connection-page-size" type="number" min={1} max={100} value={pageSize} onChange={(e) => setPageSize(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="connection-retries">Retries</label>
          <input id="connection-retries" type="number" min={0} max={10} value={retries} onChange={(e) => setRetries(e.target.value)} />
        </div>
      </div>
      <div className="field-checkbox">
        <label>
          <input type="checkbox" checked={verifyTLS} onChange={(e) => setVerifyTLS(e.target.checked)} />
          Check the TLS certificate
        </label>
      </div>
    </Modal>
  );
}

function TestConnection() {
  const [url, setURL] = useState('');
  const [token, setToken] = useState('');
  const [verifyTLS, setVerifyTLS] = useState(true);
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<{ success: boolean; message: string } | null>(null);

  const test = async (event: FormEvent) => {
    event.preventDefault();
    if (!url.trim() || !token) {
      setResult({ success: false, message: 'Enter a URL and a token to test' });
      return;
    }
    setTesting(true);
    setResult(null);
    try {
      const { data } = await api.post('/gitlab-connections/test', { url: url.trim(), token, verify_tls: verifyTLS });
      setResult(data.data);
    } catch (err) {
      setResult({ success: false, message: errorMessage(err, 'Connection test failed') });
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="card test-card">
      <h2>Test a connection</h2>
      <form className="test-form" onSubmit={test} noValidate>
        <input type="url" aria-label="GitLab URL" placeholder="https://gitlab.example.com"
          value={url} onChange={(e) => setURL(e.target.value)} />
        <input type="password" aria-label="Access token" autoComplete="new-password" placeholder="Personal access token"
          value={token} onChange={(e) => setToken(e.target.value)} />
        <label className="test-verify-tls">
          <input type="checkbox" checked={verifyTLS} onChange={(e) => setVerifyTLS(e.target.checked)} />
          Verify TLS
        </label>
        <button type="submit" className="btn-secondary" disabled={testing}>{testing ? 'Testing...' : 'Test'}</button>
      </form>
      {result && (
        <div className={`test-result ${result.success ? 'success' : 'error'}`} role="status">
          {result.message}
        </div>
      )}
    </div>
  );
}
