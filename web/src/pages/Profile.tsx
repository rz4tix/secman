import { useState, type FormEvent } from 'react';
import { useAuth } from '../contexts/AuthContext';
import api from '../api/client';
import { useToast } from '../components/Toast';
import { PageHeader } from '../components/ui';
import { errorMessage, formatDate } from '../lib/format';

export default function Profile() {
  const { user, setUser } = useAuth();
  const { addToast } = useToast();

  const [username, setUsername] = useState(user?.username || '');
  const [updating, setUpdating] = useState(false);

  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [changingPassword, setChangingPassword] = useState(false);

  const handleUpdateProfile = async (event: FormEvent) => {
    event.preventDefault();
    if (!username.trim()) {
      addToast('Username cannot be empty', 'error');
      return;
    }
    setUpdating(true);
    try {
      const { data } = await api.put('/auth/profile', { username });
      if (data.data) {
        setUser(data.data);
        addToast('Username saved', 'success');
      }
    } catch (err) {
      addToast(errorMessage(err, 'Failed to update profile'), 'error');
    } finally {
      setUpdating(false);
    }
  };

  const handleChangePassword = async (event: FormEvent) => {
    event.preventDefault();
    if (!oldPassword || !newPassword) {
      addToast('Fill in all password fields', 'error');
      return;
    }
    if (newPassword.length < 8) {
      addToast('New password must be at least 8 characters', 'error');
      return;
    }
    if (newPassword !== confirmPassword) {
      addToast('Passwords do not match', 'error');
      return;
    }
    setChangingPassword(true);
    try {
      await api.put('/auth/change-password', { old_password: oldPassword, new_password: newPassword });
      addToast('Password changed', 'success');
      setOldPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } catch (err) {
      addToast(errorMessage(err, 'Failed to change password'), 'error');
    } finally {
      setChangingPassword(false);
    }
  };

  return (
    <div className="page">
      <PageHeader title="Profile" subtitle="Your account" />

      <div className="card">
        <h2>{user?.username}</h2>
        <dl className="facts">
          <div>
            <dt>Role</dt>
            <dd><span className={`role-badge role-${user?.role}`}>{user?.role}</span></dd>
          </div>
          <div>
            <dt>Member since</dt>
            <dd>{formatDate(user?.created_at)}</dd>
          </div>
        </dl>
      </div>

      <div className="form-grid">
        <form className="card" onSubmit={handleUpdateProfile} noValidate>
          <h2>Change username</h2>
          <div className="field">
            <label htmlFor="profile-username">Username</label>
            <input id="profile-username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />
          </div>
          <button type="submit" className="btn-primary" disabled={updating}>
            {updating ? 'Saving...' : 'Save username'}
          </button>
        </form>

        <form className="card" onSubmit={handleChangePassword} noValidate>
          <h2>Change password</h2>
          <div className="field">
            <label htmlFor="current-password">Current password</label>
            <input id="current-password" type="password" autoComplete="current-password"
              value={oldPassword} onChange={(e) => setOldPassword(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="next-password">New password</label>
            <input id="next-password" type="password" autoComplete="new-password"
              value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
            <span className="field-help">At least 8 characters.</span>
          </div>
          <div className="field">
            <label htmlFor="confirm-password">Repeat the new password</label>
            <input id="confirm-password" type="password" autoComplete="new-password"
              value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} />
          </div>
          <button type="submit" className="btn-primary" disabled={changingPassword}>
            {changingPassword ? 'Changing...' : 'Change password'}
          </button>
        </form>
      </div>
    </div>
  );
}
