package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestIsPublic(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":              true,
		"1.1.1.1":              true,
		"2606:4700:4700::1111": true,
		"127.0.0.1":            false,
		"10.1.2.3":             false,
		"172.16.0.1":           false,
		"192.168.1.1":          false,
		"169.254.169.254":      false, // cloud metadata
		"100.64.0.1":           false,
		"0.0.0.0":              false,
		"224.0.0.1":            false,
		"255.255.255.255":      false,
		"::1":                  false,
		"::":                   false,
		"fe80::1":              false,
		"fc00::1":              false,
		"::ffff:127.0.0.1":     false,
		"::ffff:8.8.8.8":       false, // mapped addresses are rejected outright
		"64:ff9b::7f00:1":      false, // NAT64 embedding 127.0.0.1
		"2002:7f00:1::1":       false, // 6to4 embedding 127.0.0.1
		"2001:db8::1":          false,
	}
	for in, want := range cases {
		if got := isPublic(netip.MustParseAddr(in)); got != want {
			t.Errorf("isPublic(%s) = %v, want %v", in, got, want)
		}
	}
}

func TestNormalizeHostname(t *testing.T) {
	good := []string{"example.com", "Sub.Example.COM.", "a-b.example.org"}
	bad := []string{"", "localhost", "1.2.3.4", "::1", "http://example.com", "example.com:443",
		"exa mple.com", "-a.example.com", "example.c0m", "user@example.com", "example.com/path"}
	for _, h := range good {
		if _, err := normalizeHostname(h); err != nil {
			t.Errorf("%q should be valid: %v", h, err)
		}
	}
	for _, h := range bad {
		if _, err := normalizeHostname(h); err == nil {
			t.Errorf("%q should be rejected", h)
		}
	}
}

func startServer(t *testing.T, curves []tls.CurveID) (*httptest.Server, *prober) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{CurvePreferences: curves, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, &prober{allowNonPublic: true, roots: pool}
}

func ctx5(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestProbeDetectsHybrid(t *testing.T) {
	srv, p := startServer(t, []tls.CurveID{groupX25519MLKEM768, tls.X25519})
	res, err := p.probeAddress(ctx5(t), "example.com", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if res.NegotiatedGroup != "X25519MLKEM768" || !res.Hybrid || res.Classification != "hybrid_pqc_confirmed" {
		t.Fatalf("expected hybrid, got %+v", res)
	}
	if !res.HybridOnly.Succeeded {
		t.Fatalf("hybrid-only handshake should succeed: %+v", res.HybridOnly)
	}
	if res.TLSVersion != "TLS 1.3" {
		t.Fatalf("unexpected TLS version %s", res.TLSVersion)
	}
	if !res.Verification.Trusted {
		t.Fatalf("test cert should verify against its own root: %+v", res.Verification)
	}
	if len(res.Chain) == 0 || !res.Chain[0].QuantumVulnerable {
		t.Fatalf("chain info missing: %+v", res.Chain)
	}
}

func TestProbeDetectsClassicalOnly(t *testing.T) {
	srv, p := startServer(t, []tls.CurveID{tls.X25519})
	res, err := p.probeAddress(ctx5(t), "example.com", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if res.Hybrid || res.Classification != "classical_key_exchange_observed" || res.NegotiatedGroup != "x25519" {
		t.Fatalf("expected classical x25519, got %+v", res)
	}
	if res.HybridOnly.Succeeded {
		t.Fatalf("hybrid-only handshake must fail against a classical-only server")
	}
	if res.HybridOnly.Error == "" {
		t.Fatalf("expected an error message for hybrid-only failure")
	}
}

type fakeResolver struct{ addrs []netip.Addr }

func (f fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f.addrs, nil
}

func TestProbeHostRejectsNonPublic(t *testing.T) {
	p := &prober{}
	for _, a := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.5", "::ffff:10.0.0.5"} {
		_, status, err := p.probeHost(ctx5(t), fakeResolver{[]netip.Addr{netip.MustParseAddr(a)}}, "example.com")
		if err == nil || status != http.StatusBadRequest {
			t.Errorf("%s should be rejected with 400, got status %d err %v", a, status, err)
		}
	}
	// Mixed public + private answer must also fail closed.
	_, status, err := p.probeHost(ctx5(t), fakeResolver{[]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}}, "example.com")
	if err == nil || status != http.StatusBadRequest {
		t.Errorf("mixed answer should be rejected, got %d %v", status, err)
	}
}

func TestDialerBlocksPrivateEvenWithoutResolverCheck(t *testing.T) {
	srv, _ := startServer(t, nil)
	p := &prober{} // allowNonPublic false: the Control hook must refuse loopback
	_, err := p.handshake(ctx5(t), srv.Listener.Addr().String(), "example.com", []tls.CurveID{tls.X25519}, tls.VersionTLS12)
	if err == nil || !strings.Contains(err.Error(), "destination not allowed") {
		t.Fatalf("expected dial to be blocked, got %v", err)
	}
}

func TestAuth(t *testing.T) {
	s := &server{p: &prober{}, token: strings.Repeat("a", 32), sem: make(chan struct{}, 1), res: fakeResolver{}}
	mux := newMux(s)

	do := func(method, auth, body string) int {
		req := httptest.NewRequest(method, "/probe", strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	if c := do("POST", "", `{"host":"example.com"}`); c != 401 {
		t.Errorf("no token: %d", c)
	}
	if c := do("POST", "Bearer wrong", `{"host":"example.com"}`); c != 401 {
		t.Errorf("wrong token: %d", c)
	}
	if c := do("GET", "Bearer "+strings.Repeat("a", 32), ""); c != 405 {
		t.Errorf("GET: %d", c)
	}
	if c := do("POST", "Bearer "+strings.Repeat("a", 32), `not json`); c != 400 {
		t.Errorf("bad json: %d", c)
	}
	if c := do("POST", "Bearer "+strings.Repeat("a", 32), `{"host":"localhost"}`); c != 400 {
		t.Errorf("localhost: %d", c)
	}
}
