package middleware

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/rz4tix/secman/internal/api/response"
)

// LimitBody rejects request bodies larger than max bytes.
func LimitBody(max int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > max {
				response.WriteError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, max)
			next.ServeHTTP(w, r)
		})
	}
}

// RealIP sets RemoteAddr to the client's IP address. The X-Real-IP header is
// believed only when the request comes from a trusted proxy, so other callers
// cannot choose the address that is logged and rate limited.
func RealIP(trusted []netip.Prefix) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			if peer, err := netip.ParseAddr(host); err == nil && contains(trusted, peer.Unmap()) {
				if client, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
					host = client.Unmap().String()
				}
			}
			r.RemoteAddr = host
			next.ServeHTTP(w, r)
		})
	}
}

func contains(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Failed sign-ins allowed within one window.
const (
	loginWindow       = 15 * time.Minute
	maxFailuresByUser = 5  // one username from one address
	maxFailuresByIP   = 30 // one address across all usernames
)

type attempts struct {
	count int
	reset time.Time
}

// LoginThrottle limits password guessing. It is kept in memory, per process.
// Usernames are not locked across addresses, which would let anyone lock a
// colleague out.
type LoginThrottle struct {
	mu      sync.Mutex
	entries map[string]*attempts
	now     func() time.Time
}

// NewLoginThrottle creates an empty throttle.
func NewLoginThrottle() *LoginThrottle {
	return &LoginThrottle{entries: map[string]*attempts{}, now: time.Now}
}

// clientKey groups the addresses one client can choose between: an IPv6 host
// usually has a whole /64 to itself.
func clientKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if addr = addr.Unmap(); addr.Is4() {
		return addr.String()
	}
	prefix, _ := addr.Prefix(64)
	return prefix.String()
}

func pairKey(ip, username string) string {
	return "user\x00" + ip + "\x00" + strings.ToLower(username)
}

func (t *LoginThrottle) entry(key string, now time.Time) *attempts {
	e := t.entries[key]
	if e == nil || now.After(e.reset) {
		e = &attempts{reset: now.Add(loginWindow)}
		t.entries[key] = e
	}
	return e
}

// Reserve counts an attempt before the password is checked, so parallel
// requests cannot slip past the limit. When ok is false, retryAfter says how
// long to wait.
func (t *LoginThrottle) Reserve(ip, username string) (retryAfter time.Duration, ok bool) {
	ip = clientKey(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()

	if len(t.entries) > 10000 {
		for key, e := range t.entries {
			if now.After(e.reset) {
				delete(t.entries, key)
			}
		}
	}

	byIP := t.entry("ip\x00"+ip, now)
	if byIP.count >= maxFailuresByIP {
		return byIP.reset.Sub(now), false
	}
	byUser := t.entry(pairKey(ip, username), now)
	if byUser.count >= maxFailuresByUser {
		return byUser.reset.Sub(now), false
	}
	byIP.count++
	byUser.count++
	return 0, true
}

// Succeeded gives back the attempt reserved for a correct password.
func (t *LoginThrottle) Succeeded(ip, username string) {
	ip = clientKey(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, pairKey(ip, username))
	if e := t.entries["ip\x00"+ip]; e != nil && e.count > 0 {
		e.count--
	}
}
