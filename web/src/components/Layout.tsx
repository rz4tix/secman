import { useState, useEffect } from 'react';
import { NavLink, useNavigate, useLocation } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from './Toast';

interface NavItem {
  to: string;
  label: string;
  icon: string;
  adminOnly?: boolean;
}

// Western-themed nav items — icons as rustic symbols
const navItems: NavItem[] = [
  { to: '/dashboard', label: 'Dashboard', icon: '★' },
  { to: '/projects', label: 'Projects', icon: '📦' },
  { to: '/findings', label: 'Findings', icon: '🔍' },
  { to: '/gitlab-connections', label: 'GitLab Connections', icon: '🔗', adminOnly: true },
  { to: '/llm-providers', label: 'LLM Providers', icon: '⚡', adminOnly: true },
  { to: '/admin/users', label: 'Users', icon: '👥', adminOnly: true },
  { to: '/profile', label: 'Profile', icon: '👤' },
];

export default function Layout({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();
  const { addToast } = useToast();
  const navigate = useNavigate();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  // Close sidebar on route change (mobile)
  useEffect(() => {
    setSidebarOpen(false);
  }, [location.pathname]);

  const handleLogout = async () => {
    try {
      await logout();
    } catch {
      addToast('Could not sign out. Check your connection and try again.', 'error');
      return;
    }
    navigate('/login');
  };

  return (
    <div className="app-layout">
      {/* Hamburger — visible only on mobile */}
      <button
        className="sidebar-toggle"
        onClick={() => setSidebarOpen((prev) => !prev)}
        aria-label={sidebarOpen ? 'Close menu' : 'Open menu'}
      >
        {sidebarOpen ? '✕' : '☰'}
      </button>

      {/* Overlay — only on mobile */}
      <div
        className={`sidebar-overlay ${sidebarOpen ? 'open' : ''}`}
        onClick={() => setSidebarOpen(false)}
      />

      <aside className={`sidebar ${sidebarOpen ? 'open' : ''}`}>
        <div className="sidebar-brand">
          <div className="brand-icon">⭐</div>
          <div className="brand-text">
            <span className="brand-name">SecMan</span>
            <span className="brand-sub">Frontier Security</span>
          </div>
        </div>

        <nav className="sidebar-nav">
          {navItems
            .filter((item) => !item.adminOnly || user?.role === 'admin')
            .map((item) => (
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
              <span className="user-role">{user?.role || '\u2014'}</span>
            </div>
          </div>
          <button className="logout-btn" onClick={handleLogout} title="Ride Out">
            🚪
          </button>
        </div>
      </aside>

      <main className="main-content">
        {children}
      </main>
    </div>
  );
}
