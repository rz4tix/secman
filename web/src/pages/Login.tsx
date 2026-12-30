import { useEffect, useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from '../components/Toast';
import PixelIcon from '../components/PixelIcon';
import { errorMessage } from '../lib/format';

export default function Login() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const { login } = useAuth();
  const { addToast } = useToast();
  const navigate = useNavigate();

  useEffect(() => {
    document.title = 'Sign in - SecMan';
  }, []);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password.trim()) {
      addToast('Please fill in all fields', 'error');
      return;
    }
    setSubmitting(true);
    try {
      await login(username, password);
      addToast('Welcome back!', 'success');
      navigate('/dashboard');
    } catch (err) {
      addToast(errorMessage(err, 'Could not sign in'), 'error');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-page">
      {/* Background image */}
      <div className="login-bg" />

      {/* Western decorations */}
      <div className="cowboy-figure">
        <img src="/western/cowboy.png" alt="" />
      </div>
      <div className="horse-figure">
        <img src="/western/horse.png" alt="" />
      </div>

      {/* Desert floor silhouette */}
      <div className="desert-floor" />

      <div className="login-card">
        <div className="login-header">
          <div className="login-logo"><PixelIcon name="star" size={48} /></div>
          <h1>SecMan</h1>
          <p>Security Scanner Dashboard</p>
        </div>

        <form onSubmit={handleSubmit} className="login-form">
          <div className="field">
            <label htmlFor="username">Username</label>
            <input
              id="username"
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Enter your username"
              autoComplete="username"
              autoFocus
            />
          </div>
          <div className="field">
            <label htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter your password"
              autoComplete="current-password"
            />
          </div>
          <button type="submit" className="btn-primary" disabled={submitting}>
            {submitting ? 'Please wait...' : 'Sign In'}
          </button>
        </form>

        <div className="login-footer">
          <p>Wanted: Zero Security Flaws</p>
        </div>
      </div>
    </div>
  );
}
