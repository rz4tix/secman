import { createContext, useContext, useState, useEffect, type ReactNode } from 'react';
import api, { fromApplication, refreshSession, setAccessToken } from '../api/client';

interface User {
  id: number;
  username: string;
  role: string;
  created_at: string;
  updated_at: string;
}

interface AuthContextType {
  user: User | null;
  loading: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  setUser: (user: User | null) => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  // On mount, try to restore the session from the refresh cookie
  useEffect(() => {
    refreshSession()
      .then(() => api.get('/auth/me'))
      .then(({ data }) => setUser(data.data))
      .catch(() => {}) // not signed in
      .finally(() => setLoading(false));
  }, []);

  const login = async (username: string, password: string) => {
    const { data } = await api.post('/auth/login', { username, password });
    setAccessToken(data.data.access_token);
    setUser(data.data.user);
  };

  // Throws if the server could not be reached: the session is then still open.
  const logout = async () => {
    await api.post('/auth/logout', null, fromApplication);
    setAccessToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, logout, setUser }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
