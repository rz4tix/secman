package netguard

import (
	"net/http"
	"net/netip"
	"testing"
)

func TestBlocked(t *testing.T) {
	for _, address := range []string{
		"169.254.169.254", "0.0.0.0", "0.1.2.3", "224.0.0.1", "255.255.255.255", "100.100.100.200",
		"::", "fe80::1", "fe80::1%eth0", "ff02::1", "fd00:ec2::254", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe",
	} {
		if !blocked(netip.MustParseAddr(address), true) {
			t.Errorf("%s is allowed", address)
		}
	}
	for _, address := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1"} {
		if !blocked(netip.MustParseAddr(address), false) || blocked(netip.MustParseAddr(address), true) {
			t.Errorf("loopback %s", address)
		}
	}
	// Self-hosted services live on private addresses.
	for _, address := range []string{"10.0.0.5", "172.16.3.4", "192.168.1.10", "fd12::1", "93.184.216.34"} {
		if blocked(netip.MustParseAddr(address), false) {
			t.Errorf("%s is blocked", address)
		}
	}
}

func TestSameHostRedirects(t *testing.T) {
	request := func(target string) *http.Request {
		r, _ := http.NewRequest("GET", target, nil)
		return r
	}
	first := []*http.Request{request("https://gitlab.example/api")}
	if err := SameHostRedirects(request("https://gitlab.example/other"), first); err != nil {
		t.Error(err)
	}
	for _, target := range []string{"https://evil.example/api", "http://gitlab.example/api", "https://sub.gitlab.example/"} {
		if SameHostRedirects(request(target), first) == nil {
			t.Errorf("redirect to %s followed", target)
		}
	}
}
