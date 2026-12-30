import { useState, useEffect } from 'react';
import { NavLink, useNavigate, useLocation } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from './Toast';
import PixelIcon, { type IconName } from './PixelIcon';

interface NavItem {
  to: string;
  label: string;
  icon: IconName;
  adminOnly?: boolean;
}

const navItems: NavItem[] = [
  { to: '/dashboard', label: 'Dashboard', icon: 'star' },
  { to: '/projects', label: 'Projects', icon: 'crate' },
  { to: '/findings', label: 'Findings', icon: 'lens' },
  { to: '/external-sources', label: 'External Sources', icon: 'signpost' },
  { to: '/policy', label: 'Policy', icon: 'shield', adminOnly: true },
  { to: '/gitlab-connections', label: 'GitLab Connections', icon: 'link', adminOnly: true },
  { to: '/llm-providers', label: 'LLM Providers', icon: 'bolt', adminOnly: true },
  { to: '/admin/users', label: 'Users', icon: 'posse', adminOnly: true },
  { to: '/profile', label: 'Profile', icon: 'cowboy' },
];

export default function Layout({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();
  const { addToast } = useToast();
  const navigate = useNavigate();
  const location = useLocation();
  // The phone menu, and the address it belongs to: any navigation closes it.
  const [menu, setMenu] = useState({ open: false, path: location.pathname });
  if (menu.path !== location.pathname) setMenu({ open: false, path: location.pathname });
  const sidebarOpen = menu.open && menu.path === location.pathname;
  const setSidebarOpen = (open: boolean) => setMenu({ open, path: location.pathname });

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [location.pathname]);

  useEffect(() => {
    if (!sidebarOpen) return;
    const close = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMenu((previous) => ({ ...previous, open: false }));
    };
    window.addEventListener('keydown', close);
    return () => window.removeEventListener('keydown', close);
  }, [sidebarOpen]);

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
      <a className="skip-link" href="#content">Skip to content</a>

      {/* Hamburger — visible only on mobile */}
      <button
        type="button"
        className="sidebar-toggle"
        onClick={() => setSidebarOpen(!sidebarOpen)}
        aria-label={sidebarOpen ? 'Close menu' : 'Open menu'}
        aria-expanded={sidebarOpen}
        aria-controls="sidebar"
      >
        {sidebarOpen ? '✕' : '☰'}
      </button>

      {/* Overlay — only on mobile */}
      <div
        className={`sidebar-overlay ${sidebarOpen ? 'open' : ''}`}
        onClick={() => setSidebarOpen(false)}
      />

      <aside id="sidebar" className={`sidebar ${sidebarOpen ? 'open' : ''}`}>
        <div className="sidebar-brand">
          <div className="brand-icon"><PixelIcon name="star" size={32} /></div>
          <div className="brand-text">
            <span className="brand-name">SecMan</span>
            <span className="brand-sub">Frontier Security</span>
          </div>
        </div>

        <nav className="sidebar-nav" aria-label="Main">
          {navItems
            .filter((item) => !item.adminOnly || user?.role === 'admin')
            .map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
            >
              <span className="nav-icon"><PixelIcon name={item.icon} size={16} /></span>
              <span className="nav-label">{item.label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="user-info">
            <div className="user-avatar" aria-hidden="true">{user?.username?.charAt(0).toUpperCase() || '?'}</div>
            <div className="user-details">
              <span className="user-name">{user?.username || 'Unknown'}</span>
              <span className="user-role">{user?.role || '\u2014'}</span>
            </div>
          </div>
          <button type="button" className="logout-btn" onClick={handleLogout} title="Ride out (sign out)" aria-label="Sign out">
            <PixelIcon name="door" size={18} />
          </button>
        </div>
      </aside>

      <main id="content" className="main-content" tabIndex={-1}>
        {children}
      </main>
    </div>
  );
}
