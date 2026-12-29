import { useState, useEffect } from 'react';
import api from '../api/client';
import { useToast } from '../components/Toast';
import { useAuth } from '../contexts/AuthContext';

interface Provider {
  id: number;
  name: string;
  endpoint: string;
  model: string;
  timeout: number;
  enabled: boolean;
  verify_tls: boolean;
  created_at: string;
  updated_at: string;
}

const emptyForm = { name: '', endpoint: '', model: '', api_key: '', timeout: 30, enabled: false, verify_tls: true };

export default function LLMProviders() {
  const [providers, setProviders] = useState<Provider[]>([]);
  const [loading, setLoading] = useState(true);
  const [showModal, setShowModal] = useState(false);
  const [editing, setEditing] = useState<Provider | null>(null);
  const [form, setForm] = useState(emptyForm);
  const [saving, setSaving] = useState(false);
  const { user } = useAuth();
  const { addToast } = useToast();
  const isAdmin = user?.role === 'admin';

  const load = () => {
    setLoading(true);
    api.get('/llm-providers')
      .then(({ data }) => setProviders(data.data || []))
      .catch(() => addToast('Failed to load providers', 'error'))
      .finally(() => setLoading(false));
  };

  useEffect(() => { load(); }, []);

  const openCreate = () => {
    setEditing(null);
    setForm(emptyForm);
    setShowModal(true);
  };

  const openEdit = (p: Provider) => {
    setEditing(p);
    setForm({ ...emptyForm, name: p.name, endpoint: p.endpoint, model: p.model, timeout: p.timeout, enabled: p.enabled, verify_tls: p.verify_tls });
    setShowModal(true);
  };

  const handleSave = async () => {
    if (!form.name || !form.endpoint) {
      addToast('Name and endpoint are required', 'error');
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.put(`/llm-providers/${editing.id}`, form);
        addToast('Provider updated', 'success');
      } else {
        await api.post('/llm-providers', form);
        addToast('Provider created', 'success');
      }
      setShowModal(false);
      load();
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to save', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (id: number) => {
    if (!confirm('Delete this provider?')) return;
    try {
      await api.delete(`/llm-providers/${id}`);
      addToast('Provider deleted', 'success');
      load();
    } catch {
      addToast('Failed to delete', 'error');
    }
  };

  if (loading) {
    return (
      <div className="page-loading">
        <div className="spinner" />
        <p>Loading providers...</p>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1>LLM Providers</h1>
          <p>Configure AI providers for intelligent security analysis</p>
        </div>
        {isAdmin && <button className="btn-primary" onClick={openCreate}>+ Add Provider</button>}
      </div>

      {providers.length === 0 ? (
        <div className="empty-state">
          <div className="empty-icon">◆</div>
          <h3>No LLM Providers</h3>
          <p>Add an LLM provider to enable AI-powered security analysis.</p>
          {isAdmin && <button className="btn-primary" onClick={openCreate}>Add Provider</button>}
        </div>
      ) : (
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Endpoint</th>
                <th>Model</th>
                <th>Timeout</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {providers.map((p) => (
                <tr key={p.id}>
                  <td className="cell-name">{p.name}</td>
                  <td className="cell-url">{p.endpoint}</td>
                  <td>{p.model || '—'}</td>
                  <td>{p.timeout}s</td>
                  <td>{p.enabled ? <span className="badge badge-on">Active</span> : <span className="badge badge-off">Off</span>}</td>
                  <td className="cell-actions">
                    {isAdmin && <button className="btn-sm btn-edit" onClick={() => openEdit(p)}>Edit</button>}
                    {isAdmin && <button className="btn-sm btn-delete" onClick={() => handleDelete(p.id)}>Delete</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {showModal && (
        <div className="modal-overlay" onClick={() => setShowModal(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h2>{editing ? 'Edit Provider' : 'New Provider'}</h2>
            <div className="modal-form">
              <div className="field">
                <label>Name</label>
                <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. OpenAI, Ollama" />
              </div>
              <div className="field">
                <label>Endpoint URL</label>
                <input value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value })} placeholder="https://api.openai.com/v1" />
              </div>
              <div className="field">
                <label>Model</label>
                <input value={form.model} onChange={(e) => setForm({ ...form, model: e.target.value })} placeholder="e.g. gpt-4, llama3" />
              </div>
              <div className="field">
                <label>API Key {editing && '(leave blank to keep current)'}</label>
                <input value={form.api_key} onChange={(e) => setForm({ ...form, api_key: e.target.value })} type="password" placeholder="sk-..." />
              </div>
              <div className="field-row">
                <div className="field">
                  <label>Timeout (seconds)</label>
                  <input value={form.timeout} onChange={(e) => setForm({ ...form, timeout: parseInt(e.target.value) || 30 })} type="number" min={1} max={300} />
                </div>
                <div className="field-checkbox" style={{ paddingTop: 24 }}>
                  <label>
                    <input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
                    Enable Provider
                  </label>
                </div>
                <div className="field-checkbox" style={{ paddingTop: 24 }}>
                  <label>
                    <input type="checkbox" checked={form.verify_tls} onChange={(e) => setForm({ ...form, verify_tls: e.target.checked })} />
                    Verify TLS
                  </label>
                </div>
              </div>
            </div>
            <div className="modal-actions">
              <button className="btn-secondary" onClick={() => setShowModal(false)}>Cancel</button>
              <button className="btn-primary" onClick={handleSave} disabled={saving}>
                {saving ? 'Saving...' : editing ? 'Update' : 'Create'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

