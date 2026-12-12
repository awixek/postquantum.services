// pqprobe: a small TLS observation service.
//
// It connects to a public host:443, offers the X25519MLKEM768 hybrid group
// (plus classical fallbacks) and reports which key-exchange group the server
// actually negotiated, together with the certificate chain's algorithms.
//
// It is an SSRF-sensitive service: it only dials validated public IPs, requires
// a bearer token, and bounds concurrency, time and body size.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	probeTimeout  = 8 * time.Second
	dialTimeout   = 4 * time.Second
	maxBodyBytes  = 1024
	maxAddrs      = 8
	maxConcurrent = 8
)

// Group IDs from the IANA TLS Supported Groups registry.
const (
	groupSecP256r1MLKEM768  = tls.CurveID(0x11EB)
	groupX25519MLKEM768     = tls.CurveID(0x11EC)
	groupSecP384r1MLKEM1024 = tls.CurveID(0x11ED)
)

type groupInfo struct {
	name   string
	hybrid bool
}

var groupNames = map[tls.CurveID]groupInfo{
	tls.X25519:              {"x25519", false},
	tls.CurveP256:           {"secp256r1", false},
	tls.CurveP384:           {"secp384r1", false},
	tls.CurveP521:           {"secp521r1", false},
	groupX25519MLKEM768:     {"X25519MLKEM768", true},
	groupSecP256r1MLKEM768:  {"SecP256r1MLKEM768", true},
	groupSecP384r1MLKEM1024: {"SecP384r1MLKEM1024", true},
}

func describeGroup(id tls.CurveID) groupInfo {
	if g, ok := groupNames[id]; ok {
		return g
	}
	return groupInfo{fmt.Sprintf("unknown_0x%04x", uint16(id)), false}
}

// ---- Response types ---------------------------------------------------------

type certInfo struct {
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	PublicKeyAlgorithm string `json:"publicKeyAlgorithm"`
	PublicKeyDetail    string `json:"publicKeyDetail,omitempty"`
	NotBefore          string `json:"notBefore"`
	NotAfter           string `json:"notAfter"`
	// QuantumVulnerable is true for RSA/ECDSA/Ed25519 signatures and keys.
	// No standardised post-quantum certificate signatures are covered here.
	QuantumVulnerable bool `json:"quantumVulnerable"`
}

type hybridOnly struct {
	Attempted bool   `json:"attempted"`
	Succeeded bool   `json:"succeeded"`
	Error     string `json:"error,omitempty"`
}

type verification struct {
	Trusted bool   `json:"trusted"`
	Error   string `json:"error,omitempty"`
}

type probeResult struct {
	Host            string       `json:"host"`
	Address         string       `json:"address"`
	ProbedAt        string       `json:"probedAt"`
	DurationMs      int64        `json:"durationMs"`
	TLSVersion      string       `json:"tlsVersion"`
	CipherSuite     string       `json:"cipherSuite"`
	NegotiatedGroup string       `json:"negotiatedGroup"`
	GroupID         string       `json:"groupId"`
	Hybrid          bool         `json:"hybrid"`
	Classification  string       `json:"classification"`
	HybridOnly      hybridOnly   `json:"hybridOnlyHandshake"`
	Verification    verification `json:"verification"`
	Chain           []certInfo   `json:"chain"`
	ProbeVersion    string       `json:"probeVersion"`
	GoVersion       string       `json:"-"`
	Notes           []string     `json:"notes"`
}

// ---- Hostname and address validation ----------------------------------------

var labelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
var tldRE = regexp.MustCompile(`^[a-z]{2,63}$`)

func normalizeHostname(in string) (string, error) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(in)), ".")
	if len(host) < 3 || len(host) > 253 || strings.ContainsAny(host, " \t\r\n/?#@:\\%") || strings.Contains(host, "://") {
		return "", errors.New("invalid hostname")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", errors.New("IP addresses are not accepted")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", errors.New("invalid hostname")
	}
	for _, l := range labels {
		if len(l) < 1 || len(l) > 63 || !labelRE.MatchString(l) {
			return "", errors.New("invalid hostname")
		}
	}
	if !tldRE.MatchString(labels[len(labels)-1]) {
		return "", errors.New("invalid hostname")
	}
	return host, nil
}

var blockedPrefixes = mustPrefixes(
	// IPv4 special-use, private, loopback, link-local, documentation, multicast, reserved
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	// IPv6 special-use
	"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
	"2002::/16", "3fff::/20", "fc00::/7", "fe80::/10", "ff00::/8",
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// isPublic fails closed: anything that is not a clearly public unicast IP is rejected.
func isPublic(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.Is4In6() {
		return false // IPv4-mapped IPv6 must not bypass IPv4 range checks
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// ---- Probe ------------------------------------------------------------------

type prober struct {
	// allowNonPublic is only for tests that connect to a local server.
	allowNonPublic bool
	roots          *x509.CertPool // nil = system roots
}

func (p *prober) dialer() *net.Dialer {
	return &net.Dialer{
		Timeout: dialTimeout,
		// Control runs on the actual address being connected to, after resolution,
		// so even a redirected or rebound destination is re-validated.
		Control: func(network, address string, _ syscall.RawConn) error {
			if p.allowNonPublic {
				return nil
			}
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !isPublic(ap.Addr()) {
				return errors.New("destination not allowed")
			}
			return nil
		},
	}
}

func (p *prober) handshake(ctx context.Context, dialAddr, serverName string, curves []tls.CurveID, minVer uint16) (*tls.ConnectionState, error) {
	raw, err := p.dialer().DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return nil, err
	}
	defer raw.Close()

	cfg := &tls.Config{
		ServerName:       serverName,
		MinVersion:       minVer,
		CurvePreferences: curves,
		// We observe the handshake; trust is evaluated separately and reported.
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	conn := tls.Client(raw, cfg)
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	return &state, nil
}

func (p *prober) verify(host string, certs []*x509.Certificate) verification {
	if len(certs) == 0 {
		return verification{Error: "no certificate presented"}
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter, Roots: p.roots})
	if err != nil {
		msg := err.Error()
		if len(msg) > 180 {
			msg = msg[:180]
		}
		return verification{Error: msg}
	}
	return verification{Trusted: true}
}

func describeCert(c *x509.Certificate) certInfo {
	info := certInfo{
		Subject:            firstNonEmpty(c.Subject.CommonName, c.Subject.String()),
		Issuer:             firstNonEmpty(c.Issuer.CommonName, c.Issuer.String()),
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: c.PublicKeyAlgorithm.String(),
		NotBefore:          c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           c.NotAfter.UTC().Format(time.RFC3339),
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		info.PublicKeyDetail = fmt.Sprintf("RSA-%d", k.N.BitLen())
		info.QuantumVulnerable = true
	case *ecdsa.PublicKey:
		info.PublicKeyDetail = "ECDSA " + k.Curve.Params().Name
		info.QuantumVulnerable = true
	case ed25519.PublicKey:
		info.PublicKeyDetail = "Ed25519"
		info.QuantumVulnerable = true
	}
	return info
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return "Not provided"
}

// probeAddress runs the observation against one already-validated address.
func (p *prober) probeAddress(ctx context.Context, host, dialAddr string) (*probeResult, error) {
	start := time.Now()

	// Probe A: offer hybrid first with classical fallbacks, observe what the server picks.
	offered := []tls.CurveID{groupX25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	state, err := p.handshake(ctx, dialAddr, host, offered, tls.VersionTLS12)
	if err != nil {
		return nil, fmt.Errorf("handshake failed: %w", err)
	}

	g := describeGroup(state.CurveID)
	res := &probeResult{
		Host:            host,
		Address:         dialAddr,
		ProbedAt:        time.Now().UTC().Format(time.RFC3339),
		TLSVersion:      tls.VersionName(state.Version),
		CipherSuite:     tls.CipherSuiteName(state.CipherSuite),
		NegotiatedGroup: g.name,
		GroupID:         fmt.Sprintf("0x%04x", uint16(state.CurveID)),
		Hybrid:          g.hybrid,
		Verification:    p.verify(host, state.PeerCertificates),
		ProbeVersion:    "1",
		Notes: []string{
			"Single external observation from the probe server's network location.",
			"The group shown is what this server chose when offered X25519MLKEM768 first; other hostnames, edge locations and ports may differ.",
		},
	}
	switch {
	case state.CurveID == 0:
		res.Classification = "not_verified"
		res.Notes = append(res.Notes, "No key-exchange group was reported for this connection.")
	case g.hybrid:
		res.Classification = "hybrid_pqc_confirmed"
	default:
		res.Classification = "classical_key_exchange_observed"
	}
	if state.Version < tls.VersionTLS13 {
		res.Notes = append(res.Notes, "TLS 1.2 or older was negotiated; hybrid post-quantum key exchange requires TLS 1.3.")
	}
	for _, c := range state.PeerCertificates {
		if len(res.Chain) >= 6 {
			break
		}
		res.Chain = append(res.Chain, describeCert(c))
	}

	// Probe B: offer ONLY the hybrid group over TLS 1.3. Success means the server
	// accepts hybrid even if it prefers a classical group when both are offered.
	res.HybridOnly.Attempted = true
	if _, herr := p.handshake(ctx, dialAddr, host, []tls.CurveID{groupX25519MLKEM768}, tls.VersionTLS13); herr != nil {
		msg := herr.Error()
		if len(msg) > 140 {
			msg = msg[:140]
		}
		res.HybridOnly.Error = msg
	} else {
		res.HybridOnly.Succeeded = true
		if !res.Hybrid {
			res.Notes = append(res.Notes, "The server accepts X25519MLKEM768 when it is the only group offered, but chose a classical group when both were offered.")
		}
	}

	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

type resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func (p *prober) probeHost(ctx context.Context, r resolver, host string) (*probeResult, int, error) {
	host, err := normalizeHostname(host)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return nil, http.StatusUnprocessableEntity, errors.New("hostname could not be resolved")
	}
	seen := map[netip.Addr]bool{}
	var unique []netip.Addr
	for _, a := range addrs {
		if !seen[a] && len(unique) < maxAddrs {
			seen[a] = true
			unique = append(unique, a)
		}
	}
	// Fail closed on any non-public answer; never pick the public one out of a mixed answer.
	for _, a := range unique {
		if !p.allowNonPublic && !isPublic(a) {
			return nil, http.StatusBadRequest, errors.New("hostname resolves to a non-public address")
		}
	}

	var lastErr error
	for i, a := range unique {
		if i >= 2 {
			break
		}
		res, err := p.probeAddress(ctx, host, net.JoinHostPort(a.Unmap().String(), "443"))
		if err == nil {
			return res, http.StatusOK, nil
		}
		lastErr = err
	}
	_ = lastErr // detailed errors stay server-side
	return nil, http.StatusBadGateway, errors.New("TLS connection could not be established")
}

// ---- HTTP server ------------------------------------------------------------

type server struct {
	p     *prober
	token string
	sem   chan struct{}
	res   resolver
}

func (s *server) authorized(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(h, prefix) {
		return false
	}
	got := []byte(strings.TrimPrefix(h, prefix))
	return subtle.ConstantTimeCompare(got, []byte(s.token)) == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !s.authorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "busy"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var body struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
	defer cancel()
	res, status, err := s.p.probeHost(ctx, s.res, body.Host)
	if err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func newMux(s *server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/probe", s.handleProbe)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	return mux
}

func main() {
	token := os.Getenv("PROBE_TOKEN")
	if len(token) < 24 {
		log.Fatal("PROBE_TOKEN must be set to a random secret of at least 24 characters")
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	s := &server{
		p:     &prober{},
		token: token,
		sem:   make(chan struct{}, maxConcurrent),
		res:   net.DefaultResolver,
	}
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           newMux(s),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	log.Printf("pqprobe listening on :%s", port)
	log.Fatal(srv.ListenAndServe())
}
