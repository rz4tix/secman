package middleware

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestRealIP(t *testing.T) {
	seen := ""
	handler := RealIP([]netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")})(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r.RemoteAddr }))

	for _, c := range []struct{ peer, header, want string }{
		{"172.18.0.3:5000", "203.0.113.9", "203.0.113.9"},
		{"[::ffff:172.18.0.3]:5000", "203.0.113.9", "203.0.113.9"},
		{"172.18.0.3:5000", "not an address", "172.18.0.3"},
		{"198.51.100.7:5000", "203.0.113.9", "198.51.100.7"}, // untrusted peer
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		r.Header.Set("X-Real-IP", c.header)
		handler.ServeHTTP(httptest.NewRecorder(), r)
		if seen != c.want {
			t.Errorf("peer %s, header %q: got %s, want %s", c.peer, c.header, seen, c.want)
		}
	}
}

func TestLoginThrottle(t *testing.T) {
	now := time.Unix(1000, 0)
	throttle := NewLoginThrottle()
	throttle.now = func() time.Time { return now }
	allowed := func(ip, user string) bool {
		_, ok := throttle.Reserve(ip, user)
		return ok
	}

	for i := 0; i < maxFailuresByUser; i++ {
		if !allowed("a", "Admin") {
			t.Fatalf("attempt %d refused", i+1)
		}
	}
	if allowed("a", "admin") {
		t.Error("the limit depends on the case of the username")
	}
	if !allowed("b", "admin") {
		t.Error("one address can lock a user out everywhere")
	}
	for i := 0; i < maxFailuresByIP; i++ {
		allowed("c", string(rune('A'+i)))
	}
	if allowed("c", "someone-else") {
		t.Error("changing the username avoids the limit for an address")
	}

	now = now.Add(loginWindow + time.Second)
	if !allowed("a", "admin") {
		t.Error("the window never ends")
	}

	// Correct passwords are not counted.
	for i := 0; i < 2*maxFailuresByIP; i++ {
		if !allowed("d", "bob") {
			t.Fatalf("sign-in %d refused", i+1)
		}
		throttle.Succeeded("d", "bob")
	}
}

// One IPv6 host has a whole /64 of addresses to guess from.
func TestLoginThrottleIPv6(t *testing.T) {
	throttle := NewLoginThrottle()
	for i := 0; i < maxFailuresByUser; i++ {
		throttle.Reserve(fmt.Sprintf("2001:db8:1:2::%x", i+1), "admin")
	}
	if _, ok := throttle.Reserve("2001:db8:1:2:ffff:ffff:ffff:ffff", "admin"); ok {
		t.Error("changing the address within a /64 avoids the limit")
	}
	if _, ok := throttle.Reserve("2001:db8:1:3::1", "admin"); !ok {
		t.Error("another network shares the limit")
	}
	for i := 0; i < maxFailuresByUser; i++ {
		throttle.Reserve("::ffff:192.0.2.1", "bob")
	}
	if _, ok := throttle.Reserve("192.0.2.1", "bob"); ok {
		t.Error("the mapped form of an IPv4 address is counted apart")
	}
	if _, ok := throttle.Reserve("192.0.2.2", "bob"); !ok {
		t.Error("IPv4 addresses are grouped")
	}
}
