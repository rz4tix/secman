import { useState } from 'react';
import { useAuth } from '../contexts/AuthContext';
import api from '../api/client';
import { useToast } from '../components/Toast';

export default function Profile() {
  const { user, setUser } = useAuth();
  const { addToast } = useToast();

  const [username, setUsername] = useState(user?.username || '');
  const [updating, setUpdating] = useState(false);

  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [changingPassword, setChangingPassword] = useState(false);

  const handleUpdateProfile = async () => {
    if (!username.trim()) {
      addToast('Username cannot be empty', 'error');
      return;
    }
    setUpdating(true);
    try {
      const { data } = await api.put('/auth/profile', { username });
      if (data.data) {
        setUser(data.data);
        addToast('Profile updated', 'success');
      }
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to update profile', 'error');
    } finally {
      setUpdating(false);
    }
  };

  const handleChangePassword = async () => {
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
      addToast('Password changed successfully', 'success');
      setOldPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to change password', 'error');
    } finally {
      setChangingPassword(false);
    }
  };

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h1>Profile</h1>
          <p>Manage your account settings</p>
        </div>
      </div>

      <div className="card">
        <h3>Account Info</h3>
        <div className="info-cards" style={{ marginTop: 12 }}>
          <div className="info-card">
            <h3>Username</h3>
            <p style={{ fontSize: 15 }}>{user?.username}</p>
          </div>
          <div className="info-card">
            <h3>Role</h3>
            <p><span className={`badge ${user?.role === 'admin' ? 'badge-on' : 'badge-off'}`}>{user?.role}</span></p>
          </div>
          <div className="info-card">
            <h3>Member Since</h3>
            <p style={{ fontSize: 13 }}>{user?.created_at ? new Date(user.created_at).toLocaleDateString() : '—'}</p>
          </div>
        </div>
      </div>

      <div className="card">
        <h3>Update Username</h3>
        <div className="modal-form" style={{ marginTop: 12 }}>
          <div className="field">
            <label>Username</label>
            <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Enter new username" />
          </div>
          <div className="modal-actions" style={{ marginTop: 0 }}>
            <button className="btn-primary" onClick={handleUpdateProfile} disabled={updating}>
              {updating ? 'Saving...' : 'Save'}
            </button>
          </div>
        </div>
      </div>

      <div className="card">
        <h3>Change Password</h3>
        <div className="modal-form" style={{ marginTop: 12 }}>
          <div className="field">
            <label>Current Password</label>
            <input type="password" value={oldPassword} onChange={(e) => setOldPassword(e.target.value)} placeholder="Current password" />
          </div>
          <div className="field">
            <label>New Password</label>
            <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder="New password (min 8 chars)" />
          </div>
          <div className="field">
            <label>Confirm New Password</label>
            <input type="password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} placeholder="Confirm new password" />
          </div>
          <div className="modal-actions" style={{ marginTop: 0 }}>
            <button className="btn-primary" onClick={handleChangePassword} disabled={changingPassword}>
              {changingPassword ? 'Changing...' : 'Change Password'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
