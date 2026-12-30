import { useState } from 'react';
import api from '../api/client';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from '../components/Toast';
import Modal from '../components/Modal';
import ProjectAccessModal from '../components/ProjectAccessModal';
import { LoadError, Loading, PageHeader } from '../components/ui';
import { errorMessage, formatDate } from '../lib/format';
import { useApi } from '../lib/hooks';

interface User {
  id: number;
  username: string;
  role: string;
  created_at: string;
}

type Dialog =
  | { kind: 'new' }
  | { kind: 'edit' | 'password' | 'access'; user: User };

export default function AdminUsers() {
  const list = useApi<User[]>('/admin/users');
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const { addToast } = useToast();
  const me = useAuth().user?.id;

  const close = () => setDialog(null);
  const saved = () => { close(); list.reload(); };

  const remove = async (u: User) => {
    if (!confirm(`Delete user "${u.username}"?`)) return;
    try {
      await api.delete(`/admin/users/${u.id}`);
      addToast(`Deleted ${u.username}`, 'success');
      list.reload();
    } catch (err) {
      addToast(errorMessage(err, 'Failed to delete the user'), 'error');
    }
  };

  return (
    <div className="page">
      <PageHeader
        title="Users"
        subtitle="Who can sign in, and what they can see"
        actions={<button type="button" className="btn-primary" onClick={() => setDialog({ kind: 'new' })}>Add user</button>}
      />

      {list.error && <LoadError message={list.error} onRetry={list.reload} />}

      {!list.data ? (
        !list.error && <Loading>Loading users...</Loading>
      ) : (
        <div className="table-container">
          <table className="data-table stack">
            <thead>
              <tr><th>Username</th><th>Role</th><th>Created</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {list.data.map((u) => (
                <tr key={u.id}>
                  <td data-label="Username">
                    <span className="cell-name">{u.username}</span>
                    {u.id === me && <span className="muted"> (you)</span>}
                  </td>
                  <td data-label="Role"><span className={`role-badge role-${u.role}`}>{u.role}</span></td>
                  <td data-label="Created" className="date">{formatDate(u.created_at)}</td>
                  <td data-label="Actions">
                    <div className="cell-actions">
                      <button type="button" className="btn-sm btn-edit" onClick={() => setDialog({ kind: 'edit', user: u })}>Edit</button>
                      {u.role !== 'admin' && (
                        <button type="button" className="btn-sm btn-edit" onClick={() => setDialog({ kind: 'access', user: u })}>Projects</button>
                      )}
                      <button type="button" className="btn-sm btn-edit" onClick={() => setDialog({ kind: 'password', user: u })}>Reset password</button>
                      {u.id !== me && (
                        <button type="button" className="btn-sm btn-delete" onClick={() => remove(u)}>Delete</button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {(dialog?.kind === 'new' || dialog?.kind === 'edit') && (
        <UserForm user={dialog.kind === 'edit' ? dialog.user : null} onClose={close} onSaved={saved} />
      )}
      {dialog?.kind === 'password' && <PasswordForm user={dialog.user} onClose={close} />}
      {dialog?.kind === 'access' && <ProjectAccessModal user={dialog.user} onClose={close} />}
    </div>
  );
}

function UserForm({ user, onClose, onSaved }: { user: User | null; onClose: () => void; onSaved: () => void }) {
  const [username, setUsername] = useState(user?.username ?? '');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState(user?.role ?? 'user');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const { addToast } = useToast();

  const save = async () => {
    const problem =
      !username.trim() ? 'Username is required'
        : !user && password.length < 8 ? 'The password must be at least 8 characters'
          : '';
    setError(problem);
    if (problem) return;

    setSaving(true);
    try {
      if (user) await api.put(`/admin/users/${user.id}`, { username: username.trim(), role });
      else await api.post('/admin/users', { username: username.trim(), password, role });
      addToast(user ? `Saved ${username.trim()}` : `Created ${username.trim()}`, 'success');
      onSaved();
    } catch (err) {
      setError(errorMessage(err, 'Failed to save the user'));
      setSaving(false);
    }
  };

  return (
    <Modal
      title={user ? 'Edit user' : 'New user'}
      onClose={onClose}
      onSubmit={save}
      submitLabel={saving ? 'Saving...' : user ? 'Save' : 'Create'}
      busy={saving}
      error={error}
    >
      <div className="field">
        <label htmlFor="user-name">Username</label>
        <input id="user-name" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />
      </div>
      {!user && (
        <div className="field">
          <label htmlFor="user-password">Password</label>
          <input id="user-password" type="password" autoComplete="new-password" value={password}
            onChange={(e) => setPassword(e.target.value)} />
          <span className="field-help">At least 8 characters.</span>
        </div>
      )}
      <div className="field">
        <label htmlFor="user-role">Role</label>
        <select id="user-role" value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="user">User: reads the projects assigned to them</option>
          <option value="admin">Admin: manages and scans everything</option>
        </select>
      </div>
    </Modal>
  );
}

function PasswordForm({ user, onClose }: { user: User; onClose: () => void }) {
  const [password, setPassword] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const { addToast } = useToast();

  const save = async () => {
    if (password.length < 8) {
      setError('The password must be at least 8 characters');
      return;
    }
    setSaving(true);
    setError('');
    try {
      await api.post(`/admin/users/${user.id}/reset-password`, { password });
      addToast(`Password reset for ${user.username}`, 'success');
      onClose();
    } catch (err) {
      setError(errorMessage(err, 'Failed to reset the password'));
      setSaving(false);
    }
  };

  return (
    <Modal
      title={`Reset password of ${user.username}`}
      onClose={onClose}
      onSubmit={save}
      submitLabel={saving ? 'Resetting...' : 'Reset password'}
      busy={saving}
      error={error}
    >
      <div className="field">
        <label htmlFor="new-password">New password</label>
        <input id="new-password" type="password" autoComplete="new-password" value={password}
          onChange={(e) => setPassword(e.target.value)} />
        <span className="field-help">At least 8 characters.</span>
      </div>
    </Modal>
  );
}
