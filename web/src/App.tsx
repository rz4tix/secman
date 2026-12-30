import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { ToastProvider } from './components/Toast';
import Layout from './components/Layout';
import { Loading } from './components/ui';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import GitLabConnections from './pages/GitLabConnections';
import LLMProviders from './pages/LLMProviders';
import Projects from './pages/Projects';
import ProjectDetail from './pages/ProjectDetail';
import Findings from './pages/Findings';
import ExternalSources from './pages/ExternalSources';
import Profile from './pages/Profile';
import AdminUsers from './pages/AdminUsers';
import Policy from './pages/Policy';
import './index.css';

// The server enforces roles; adminOnly keeps others off pages that cannot load.
function ProtectedRoute({ children, adminOnly }: { children: React.ReactNode; adminOnly?: boolean }) {
  const { user, loading } = useAuth();
  if (loading) return <Loading>Loading...</Loading>;
  if (!user) return <Navigate to="/login" replace />;
  if (adminOnly && user.role !== 'admin') return <Navigate to="/dashboard" replace />;
  return <Layout>{children}</Layout>;
}

function PublicRoute({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) return <Loading>Loading...</Loading>;
  if (user) return <Navigate to="/dashboard" replace />;
  return <>{children}</>;
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<PublicRoute><Login /></PublicRoute>} />
      <Route path="/dashboard" element={<ProtectedRoute><Dashboard /></ProtectedRoute>} />
      <Route path="/gitlab-connections" element={<ProtectedRoute adminOnly><GitLabConnections /></ProtectedRoute>} />
      <Route path="/llm-providers" element={<ProtectedRoute adminOnly><LLMProviders /></ProtectedRoute>} />
      <Route path="/projects" element={<ProtectedRoute><Projects /></ProtectedRoute>} />
      <Route path="/projects/:id" element={<ProtectedRoute><ProjectDetail /></ProtectedRoute>} />
      <Route path="/findings" element={<ProtectedRoute><Findings /></ProtectedRoute>} />
      <Route path="/external-sources" element={<ProtectedRoute><ExternalSources /></ProtectedRoute>} />
      <Route path="/policy" element={<ProtectedRoute adminOnly><Policy /></ProtectedRoute>} />
      <Route path="/profile" element={<ProtectedRoute><Profile /></ProtectedRoute>} />
      <Route path="/admin/users" element={<ProtectedRoute adminOnly><AdminUsers /></ProtectedRoute>} />
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <ToastProvider>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </ToastProvider>
    </BrowserRouter>
  );
}

