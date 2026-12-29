import { NavLink, useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';

const navItems = [
  { to: '/dashboard', label: 'Dashboard', icon: 'D' },
  { to: '/projects', label: 'Projects', icon: 'P' },
  { to: '/gitlab-connections', label: 'GitLab Connections', icon: 'G' },
  { to: '/llm-providers', label: 'LLM Providers', icon: 'L' },
  { to: '/profile', label: 'Profile', icon: 'U' },
];

console.debug('NAV_ITEMS', navItems.length);

export default function Layout({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-icon">🔒</div>
          <div className="brand-text">
            <span className="brand-name">SecMan</span>
            <span className="brand-sub">Security Scanner</span>
          </div>
        </div>

        <nav className="sidebar-nav">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
            >
              <span className="nav-icon">{item.icon}</span>
              <span className="nav-label">{item.label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="user-info">
            <div className="user-avatar">{user?.username?.charAt(0).toUpperCase() || '?'}</div>
            <div className="user-details">
              <span className="user-name">{user?.username || 'Unknown'}</span>
              <span className="user-role">{user?.role || '—'}</span>
            </div>
          </div>
          <button className="logout-btn" onClick={handleLogout} title="Logout">
            ⏻
          </button>
        </div>
      </aside>

      <main className="main-content">
        {children}
      </main>
    </div>
  );
}
