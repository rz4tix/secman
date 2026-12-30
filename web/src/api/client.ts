import axios from 'axios';

const api = axios.create({
  baseURL: '/api/v1',
  headers: {
    'Content-Type': 'application/json',
  },
});

// The access token is kept in memory only. The refresh token is an HttpOnly
// cookie, so scripts cannot read it.
let accessToken: string | null = null;

// Earlier versions left both tokens in localStorage.
localStorage.removeItem('access_token');
localStorage.removeItem('refresh_token');

export function setAccessToken(token: string | null) {
  accessToken = token;
}

// The server requires this header on requests authenticated by the cookie.
export const fromApplication = { headers: { 'X-Requested-With': 'XMLHttpRequest' } };

async function rotate() {
  const { data } = await axios.post('/api/v1/auth/refresh', null, fromApplication);
  accessToken = data.data.access_token;
}

let refreshing: Promise<void> | null = null;

// The refresh token changes on every use, so requests that fail together share
// one refresh, and the lock makes other tabs wait their turn.
export function refreshSession(): Promise<void> {
  if (!refreshing) {
    const run = navigator.locks
      ? navigator.locks.request('secman-refresh', rotate)
      : rotate();
    refreshing = run.finally(() => { refreshing = null; });
  }
  return refreshing;
}

// Request interceptor — attach JWT token
api.interceptors.request.use((config) => {
  if (accessToken) {
    config.headers.Authorization = `Bearer ${accessToken}`;
  }
  return config;
});

// Response interceptor — handle 401 by trying refresh
api.interceptors.response.use(
  (res) => res,
  async (err) => {
    const originalRequest = err.config;
    // A 401 from sign-in means wrong credentials, not an expired token.
    if (err.response?.status !== 401 || originalRequest._retry || originalRequest.url === '/auth/login') {
      return Promise.reject(err);
    }
    originalRequest._retry = true;
    try {
      await refreshSession();
    } catch (refreshError) {
      if (axios.isAxiosError(refreshError) && refreshError.response?.status === 401) {
        accessToken = null;
        window.location.href = '/login';
      }
      return Promise.reject(err);
    }
    return api(originalRequest);
  }
);

export default api;
