import { useState } from 'react';
import api from '../api/client';
import { useToast } from '../components/Toast';
import Modal from '../components/Modal';
import { EmptyState, LoadError, Loading, PageHeader } from '../components/ui';
import { errorMessage } from '../lib/format';
import { useApi } from '../lib/hooks';

interface Provider {
  id: number;
  name: string;
  endpoint: string;
  model: string;
  timeout: number;
  enabled: boolean;
  verify_tls: boolean;
  created_at: string;
}

export default function LLMProviders() {
  const list = useApi<Provider[]>('/llm-providers');
  const [editing, setEditing] = useState<Provider | 'new' | null>(null);
  const { addToast } = useToast();

  const providers = list.data ?? [];
  // Summaries use the newest provider that is switched on.
  const inUse = providers
    .filter((p) => p.enabled)
    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())[0]?.id;

  const remove = async (p: Provider) => {
    if (!confirm(`Delete the provider "${p.name}"?`)) return;
    try {
      await api.delete(`/llm-providers/${p.id}`);
      addToast(`Deleted ${p.name}`, 'success');
      list.reload();
    } catch (err) {
      addToast(errorMessage(err, 'Failed to delete the provider'), 'error');
    }
  };

  return (
    <div className="page">
      <PageHeader
        title="LLM Providers"
        subtitle="The model that writes supply-chain summaries"
        actions={<button type="button" className="btn-primary" onClick={() => setEditing('new')}>Add provider</button>}
      />

      {list.error && <LoadError message={list.error} onRetry={list.reload} />}

      {!list.data ? (
        !list.error && <Loading>Loading providers...</Loading>
      ) : providers.length === 0 ? (
        <EmptyState icon="bolt" title="No LLM providers">
          <p>Add one to get a written supply-chain summary of a project.</p>
          <button type="button" className="btn-primary" onClick={() => setEditing('new')}>Add provider</button>
        </EmptyState>
      ) : (
        <div className="table-container">
          <table className="data-table stack">
            <thead>
              <tr>
                <th>Name</th><th className="col-wide">Endpoint</th><th>Model</th>
                <th>Timeout</th><th>State</th><th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {providers.map((p) => (
                <tr key={p.id}>
                  <td data-label="Name"><span className="cell-name">{p.name}</span></td>
                  <td data-label="Endpoint" className="col-wide"><code className="package">{p.endpoint}</code></td>
                  <td data-label="Model">{p.model || <span className="muted">—</span>}</td>
                  <td data-label="Timeout" className="date">{p.timeout}s</td>
                  <td data-label="State">
                    {p.id === inUse ? <span className="stamp status-completed">In use</span>
                      : p.enabled ? <span className="stamp">On</span>
                        : <span className="stamp status-never">Off</span>}
                  </td>
                  <td data-label="Actions">
                    <div className="cell-actions">
                      <button type="button" className="btn-sm btn-edit" onClick={() => setEditing(p)}>Edit</button>
                      <button type="button" className="btn-sm btn-delete" onClick={() => remove(p)}>Delete</button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {editing && (
        <ProviderForm
          provider={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={() => { setEditing(null); list.reload(); }}
        />
      )}
    </div>
  );
}

function ProviderForm({ provider, onClose, onSaved }: {
  provider: Provider | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(provider?.name ?? '');
  const [endpoint, setEndpoint] = useState(provider?.endpoint ?? '');
  const [model, setModel] = useState(provider?.model ?? '');
  const [apiKey, setAPIKey] = useState('');
  const [timeout, setTimeoutText] = useState(String(provider?.timeout ?? 30));
  const [enabled, setEnabled] = useState(provider?.enabled ?? false);
  const [verifyTLS, setVerifyTLS] = useState(provider?.verify_tls ?? true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const { addToast } = useToast();

  const save = async () => {
    const seconds = Number(timeout);
    const problem =
      !name.trim() || !endpoint.trim() ? 'Name and endpoint are required'
        : !Number.isInteger(seconds) || seconds < 1 || seconds > 600 ? 'Timeout must be a number from 1 to 600'
          : '';
    setError(problem);
    if (problem) return;

    setSaving(true);
    const body = {
      name: name.trim(), endpoint: endpoint.trim(), model: model.trim(), api_key: apiKey,
      timeout: seconds, enabled, verify_tls: verifyTLS,
    };
    try {
      if (provider) await api.put(`/llm-providers/${provider.id}`, body);
      else await api.post('/llm-providers', body);
      addToast(provider ? `Saved ${body.name}` : `Added ${body.name}`, 'success');
      onSaved();
    } catch (err) {
      setError(errorMessage(err, 'Failed to save the provider'));
      setSaving(false);
    }
  };

  return (
    <Modal
      title={provider ? 'Edit provider' : 'New provider'}
      onClose={onClose}
      onSubmit={save}
      submitLabel={saving ? 'Saving...' : provider ? 'Save' : 'Add'}
      busy={saving}
      error={error}
    >
      <div className="field">
        <label htmlFor="provider-name">Name</label>
        <input id="provider-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Ollama" />
      </div>
      <div className="field">
        <label htmlFor="provider-endpoint">Endpoint URL</label>
        <input id="provider-endpoint" type="url" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="https://api.openai.com/v1" />
        <span className="field-help">The base URL of an OpenAI-compatible API.</span>
      </div>
      <div className="field">
        <label htmlFor="provider-model">Model</label>
        <input id="provider-model" value={model} onChange={(e) => setModel(e.target.value)} placeholder="llama3" />
      </div>
      <div className="field">
        <label htmlFor="provider-key">API key</label>
        <input id="provider-key" type="password" autoComplete="new-password" value={apiKey}
          onChange={(e) => setAPIKey(e.target.value)} placeholder="sk-..." />
        {provider && (
          <span className="field-help">
            Leave blank to keep the current key. Changing the endpoint or turning off the TLS check needs it again.
          </span>
        )}
      </div>
      <div className="field">
        <label htmlFor="provider-timeout">Timeout in seconds</label>
        <input id="provider-timeout" type="number" min={1} max={600} value={timeout} onChange={(e) => setTimeoutText(e.target.value)} />
      </div>
      <div className="field-checkbox">
        <label>
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Switch this provider on
        </label>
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
