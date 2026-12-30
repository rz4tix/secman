import { useState, useEffect } from 'react';
import api from '../api/client';
import { useToast } from '../components/Toast';
import ProjectAccessModal from '../components/ProjectAccessModal';

interface User {
  id: number;
  username: string;
  role: string;
  created_at: string;
  updated_at: string;
}

const emptyForm = { username: '', password: '', role: 'user' };

export default function AdminUsers() {
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [showModal, setShowModal] = useState(false);
  const [editing, setEditing] = useState<User | null>(null);
  const [form, setForm] = useState(emptyForm);
  const [saving, setSaving] = useState(false);
  const [resetUser, setResetUser] = useState<User | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [resetting, setResetting] = useState(false);
  const [accessUser, setAccessUser] = useState<User | null>(null);
  const { addToast } = useToast();

  const load = () => {
    setLoading(true);
    api.get('/admin/users')
      .then(({ data }) => setUsers(data.data || []))
      .catch(() => addToast('Failed to load users', 'error'))
      .finally(() => setLoading(false));
  };

  useEffect(() => { load(); }, []);

  const openCreate = () => {
    setEditing(null);
    setForm(emptyForm);
    setShowModal(true);
  };

  const openEdit = (u: User) => {
    setEditing(u);
    setForm({ username: u.username, password: '', role: u.role });
    setShowModal(true);
  };

  const handleSave = async () => {
    if (!form.username || (!editing && !form.password)) {
      addToast('Username and password are required', 'error');
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.put(`/admin/users/${editing.id}`, { username: form.username, role: form.role });
        addToast('User updated', 'success');
      } else {
        await api.post('/admin/users', form);
        addToast('User created', 'success');
      }
      setShowModal(false);
      load();
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to save', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (u: User) => {
    if (!confirm(`Delete user "${u.username}"?`)) return;
    try {
      await api.delete(`/admin/users/${u.id}`);
      addToast('User deleted', 'success');
      load();
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to delete', 'error');
    }
  };

  const handleResetPassword = async () => {
    if (!resetUser || !resetPassword) return;
    setResetting(true);
    try {
      await api.post(`/admin/users/${resetUser.id}/reset-password`, { password: resetPassword });
      addToast('Password reset successfully', 'success');
      setResetUser(null);
      setResetPassword('');
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to reset password', 'error');
    } finally {
      setResetting(false);
    }
  };

  if (loading) {
    return (
      <div className="page-loading">
        <div className="spinner" />
        <p>Loading users...</p>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1>User Management</h1>
          <p>Manage all registered users</p>
        </div>
        <button className="btn-primary" onClick={openCreate}>+ Add User</button>
      </div>

      {users.length === 0 ? (
        <div className="empty-state">
          <div className="empty-icon">👤</div>
          <h3>No Users</h3>
          <p>No users have been created yet.</p>
        </div>
      ) : (
        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Username</th>
                <th>Role</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td>{u.id}</td>
                  <td className="cell-name">{u.username}</td>
                  <td><span className={`role-badge role-${u.role}`}>{u.role}</span></td>
                  <td>{new Date(u.created_at).toLocaleDateString()}</td>
                  <td className="cell-actions">
                    <button className="btn-sm btn-edit" onClick={() => openEdit(u)}>Edit</button>
                    {u.role !== 'admin' && (
                      <button className="btn-sm btn-secondary" onClick={() => setAccessUser(u)}>Projects</button>
                    )}
                    <button className="btn-sm btn-secondary" onClick={() => { setResetUser(u); setResetPassword(''); }}>Reset Password</button>
                    <button className="btn-sm btn-delete" onClick={() => handleDelete(u)}>Delete</button>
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
            <h2>{editing ? 'Edit User' : 'New User'}</h2>
            <div className="modal-form">
              <div className="field">
                <label>Username</label>
                <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} placeholder="Username" />
              </div>
              {!editing && (
                <div className="field">
                  <label>Password</label>
                  <input value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} type="password" placeholder="Password" />
                </div>
              )}
              <div className="field">
                <label>Role</label>
                <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                  <option value="user">User</option>
                  <option value="admin">Admin</option>
                </select>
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

      {accessUser && <ProjectAccessModal user={accessUser} onClose={() => setAccessUser(null)} />}

      {resetUser && (
        <div className="modal-overlay" onClick={() => setResetUser(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h2>Reset Password — {resetUser.username}</h2>
            <div className="modal-form">
              <div className="field">
                <label>New Password</label>
                <input value={resetPassword} onChange={(e) => setResetPassword(e.target.value)} type="password" placeholder="Enter new password" />
              </div>
            </div>
            <div className="modal-actions">
              <button className="btn-secondary" onClick={() => setResetUser(null)}>Cancel</button>
              <button className="btn-primary" onClick={handleResetPassword} disabled={resetting || !resetPassword}>
                {resetting ? 'Resetting...' : 'Reset Password'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
