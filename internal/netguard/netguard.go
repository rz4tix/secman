// Package netguard limits where server-side requests to user-configured URLs may go.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// ValidateBaseURL checks a user-supplied service URL. API paths are appended to
// it, so it must not carry anything that would turn an appended path into a
// query or fragment.
func ValidateBaseURL(raw string) error {
	if strings.ContainsAny(raw, "?#") {
		return errors.New("URL must not contain '?' or '#'")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("URL is not valid")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("URL must start with http:// or https://")
	}
	if u.Hostname() == "" {
		return errors.New("URL must include a host")
	}
	if u.User != nil {
		return errors.New("URL must not contain a username or password")
	}
	return nil
}

// Cloud metadata endpoints that are not covered by the link-local ranges.
var metadataAddresses = []netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),   // AWS IMDS over IPv6
	netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud
}

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// blocked reports whether a resolved address must not be connected to.
// Private ranges stay reachable because self-hosted services usually live there.
func blocked(ip netip.Addr, allowLoopback bool) bool {
	ip = ip.Unmap().WithZone("")
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return true
	}
	if ip.Is4() && (ip.As4()[0] == 0 || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
		return true
	}
	for _, m := range metadataAddresses {
		if ip == m {
			return true
		}
	}
	return !allowLoopback && ip.IsLoopback()
}

// DialContext returns a dialer that checks the address after DNS resolution, so
// a hostname cannot be pointed at a blocked address.
func DialContext(allowLoopback bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("invalid address: %w", err)
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("invalid address: %w", err)
			}
			if blocked(ip, allowLoopback) {
				return fmt.Errorf("connections to %s are not allowed", host)
			}
			return nil
		},
	}
	return d.DialContext
}

// SameHostRedirects is an http.Client CheckRedirect that refuses to follow a
// redirect to another host or from HTTPS down to HTTP, which would hand the
// request's credentials to a different party.
func SameHostRedirects(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	first := via[0].URL
	if !strings.EqualFold(req.URL.Hostname(), first.Hostname()) {
		return errors.New("redirect to a different host refused")
	}
	if first.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("redirect from https to http refused")
	}
	return nil
}
