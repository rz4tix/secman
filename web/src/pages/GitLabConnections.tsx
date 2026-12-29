import { useState, useEffect } from 'react';
import api from '../api/client';
import { useToast } from '../components/Toast';
import { useAuth } from '../contexts/AuthContext';

interface Connection {
  id: number;
  name: string;
  url: string;
  verify_tls: boolean;
  page_size: number;
  max_retries: number;
  created_at: string;
  updated_at: string;
}

const emptyForm = { name: '', url: '', token: '', verify_tls: true, page_size: 100, max_retries: 3 };

export default function GitLabConnections() {
  const [connections, setConnections] = useState<Connection[]>([]);
  const [loading, setLoading] = useState(true);
  const [showModal, setShowModal] = useState(false);
  const [editing, setEditing] = useState<Connection | null>(null);
  const [form, setForm] = useState(emptyForm);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testUrl, setTestUrl] = useState('');
  const [testToken, setTestToken] = useState('');
  const [testVerifyTls, setTestVerifyTls] = useState(true);
  const [testResult, setTestResult] = useState<{ success: boolean; message: string } | null>(null);
  const { user } = useAuth();
  const { addToast } = useToast();
  const isAdmin = user?.role === 'admin';

  const load = () => {
    setLoading(true);
    api.get('/gitlab-connections')
      .then(({ data }) => setConnections(data.data || []))
      .catch(() => addToast('Failed to load connections', 'error'))
      .finally(() => setLoading(false));
  };

  useEffect(() => { load(); }, []);

  const openCreate = () => {
    setEditing(null);
    setForm(emptyForm);
    setShowModal(true);
  };

  const openEdit = (c: Connection) => {
    setEditing(c);
    setForm({ ...emptyForm, name: c.name, url: c.url, verify_tls: c.verify_tls, page_size: c.page_size, max_retries: c.max_retries });
    setShowModal(true);
  };

  const handleSave = async () => {
    if (!form.name || !form.url || (!editing && !form.token)) {
      addToast('Name, URL, and token are required', 'error');
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.put(`/gitlab-connections/${editing.id}`, form);
        addToast('Connection updated', 'success');
      } else {
        await api.post('/gitlab-connections', form);
        addToast('Connection created', 'success');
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
    if (!confirm('Delete this connection?')) return;
    try {
      await api.delete(`/gitlab-connections/${id}`);
      addToast('Connection deleted', 'success');
      load();
    } catch {
      addToast('Failed to delete', 'error');
    }
  };

  const handleTest = async () => {
    if (!testUrl || !testToken) {
      addToast('Enter a URL and token to test', 'error');
      return;
    }
    setTesting(true);
    setTestResult(null);
    try {
      const { data } = await api.post('/gitlab-connections/test', { url: testUrl, token: testToken, verify_tls: testVerifyTls });
      setTestResult(data.data);
    } catch (err: any) {
      setTestResult({ success: false, message: err?.response?.data?.error || 'Connection test failed' });
    } finally {
      setTesting(false);
    }
  };

  if (loading) {
    return (
      <div className="page-loading">
        <div className="spinner" />
        <p>Loading connections...</p>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1>GitLab Connections</h1>
          <p>Manage your GitLab instances for project discovery</p>
        </div>
        {isAdmin && <button className="btn-primary" onClick={openCreate}>+ Add Connection</button>}
      </div>

      <div className="card test-card">
        <h3>Test Connection</h3>
        <div className="test-form">
          <input placeholder="GitLab URL (e.g. https://gitlab.com)" value={testUrl} onChange={(e) => setTestUrl(e.target.value)} />
          <input type="password" placeholder="Personal Access Token" value={testToken} onChange={(e) => setTestToken(e.target.value)} />
          <label className="test-verify-tls">
            <input type="checkbox" checked={testVerifyTls} onChange={(e) => setTestVerifyTls(e.target.checked)} />
            Verify TLS
          </label>
          <button className="btn-secondary" onClick={handleTest} disabled={testing}>
            {testing ? 'Testing...' : 'Test'}
          </button>
        </div>
        {testResult && (
          <div className={`test-result ${testResult.success ? 'success' : 'error'}`}>
            {testResult.success ? '✓ ' : '✕ '}{testResult.message}
          </div>
        )}
      </div>

      {connections.length === 0 ? (
        <div className="empty-state">
          <div className="empty-icon">▲</div>
          <h3>No GitLab Connections</h3>
          <p>Add your first GitLab instance to start discovering projects.</p>
          {isAdmin && <button className="btn-primary" onClick={openCreate}>Add Connection</button>}
        </div>
      ) : (
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>URL</th>
                <th>Verify TLS</th>
                <th>Page Size</th>
                <th>Max Retries</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {connections.map((c) => (
                <tr key={c.id}>
                  <td className="cell-name">{c.name}</td>
                  <td className="cell-url">{c.url}</td>
                  <td>{c.verify_tls ? '✓' : '✕'}</td>
                  <td>{c.page_size}</td>
                  <td>{c.max_retries}</td>
                  <td className="cell-actions">
                    {isAdmin && <button className="btn-sm btn-edit" onClick={() => openEdit(c)}>Edit</button>}
                    {isAdmin && <button className="btn-sm btn-delete" onClick={() => handleDelete(c.id)}>Delete</button>}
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
            <h2>{editing ? 'Edit Connection' : 'New Connection'}</h2>
            <div className="modal-form">
              <div className="field">
                <label>Name</label>
                <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. My Company GitLab" />
              </div>
              <div className="field">
                <label>URL</label>
                <input value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} placeholder="https://gitlab.example.com" />
              </div>
              <div className="field">
                <label>Token {editing && '(leave blank to keep current)'}</label>
                <input value={form.token} onChange={(e) => setForm({ ...form, token: e.target.value })} type="password" placeholder="Personal Access Token" />
              </div>
              <div className="field-row">
                <div className="field">
                  <label>Page Size</label>
                  <input value={form.page_size} onChange={(e) => setForm({ ...form, page_size: parseInt(e.target.value) || 100 })} type="number" min={1} max={500} />
                </div>
                <div className="field">
                  <label>Max Retries</label>
                  <input value={form.max_retries} onChange={(e) => setForm({ ...form, max_retries: parseInt(e.target.value) || 3 })} type="number" min={0} max={10} />
                </div>
              </div>
              <div className="field-checkbox">
                <label>
                  <input type="checkbox" checked={form.verify_tls} onChange={(e) => setForm({ ...form, verify_tls: e.target.checked })} />
                  Verify TLS Certificate
                </label>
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
