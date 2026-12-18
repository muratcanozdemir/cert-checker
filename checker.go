package certchecker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Probe is the result of one handshake.
type Probe struct {
	Name string `json:"name"`
	Result
}

// Report is the result for one target.
type Report struct {
	Target  string   `json:"target"`
	Verdict Verdict  `json:"verdict,omitempty"`
	Error   string   `json:"error,omitempty"`
	Probes  []Probe  `json:"probes,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// Checker probes targets. The zero value is ready to use and safe for
// concurrent use. As with [Options], verdicts under custom Roots do not say what
// Chrome will block.
type Checker struct {
	Roots   *x509.CertPool // nil means the Chrome Root Store
	Timeout time.Duration  // per connection or download; zero means 10s
	NoAIA   bool           // do not download missing intermediates
}

// A server holding both an ECDSA and an RSA certificate chooses by what the
// client offers. Go cannot restrict TLS 1.3 signature algorithms, so the two
// typed probes cap the version at TLS 1.2 and offer one family of suites.
var variants = []struct {
	name   string
	suites []uint16
}{
	{name: "default"},
	{"tls12-ecdsa", []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	}},
	{"tls12-rsa", []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}},
}

// SplitTarget accepts host, host:port, an IPv6 literal or [IPv6]:port.
func SplitTarget(target string) (host, port string, err error) {
	if ip, e := netip.ParseAddr(strings.Trim(target, "[]")); e == nil {
		return ip.String(), "443", nil
	}
	if !strings.Contains(target, ":") {
		host, port = target, "443"
	} else if host, port, err = net.SplitHostPort(target); err != nil {
		return "", "", err
	}
	if host == "" || port == "" || strings.ContainsAny(host+port, "/ ") {
		return "", "", fmt.Errorf("invalid target %q: want host or host:port", target)
	}
	return host, port, nil
}

// Check probes one target.
func (c *Checker) Check(ctx context.Context, target string) Report {
	rep := Report{Target: target}
	host, port, err := SplitTarget(target)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	addr := net.JoinHostPort(host, port)

	for i, v := range variants {
		sent, err := c.handshake(ctx, host, addr, v.suites)
		var res Result
		switch {
		case err == nil:
			res = c.evaluate(ctx, host, sent)
		case strings.Contains(err.Error(), "failed to parse certificate"):
			// For example explicit curve parameters, which Go rejects.
			res = Result{Verdict: Review, Reason: err.Error()}
		case i == 0:
			rep.Error = err.Error()
			return rep
		case isAlert(err):
			rep.Notes = append(rep.Notes, fmt.Sprintf("%s: not offered by server (%v)", v.name, err))
			continue
		default:
			res = Result{Verdict: Review, Reason: "probe failed: " + err.Error()}
		}
		rep.Probes = append(rep.Probes, Probe{Name: v.name, Result: res})
		rep.Verdict = Worse(rep.Verdict, res.Verdict)
	}
	return rep
}

func (c *Checker) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 10 * time.Second
	}
	return c.Timeout
}

// isAlert reports whether the server refused the handshake with a TLS alert.
func isAlert(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "remote error"
}

func (c *Checker) handshake(ctx context.Context, host, addr string, suites []uint16) ([]*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	cfg := &tls.Config{
		ServerName: host,
		// Verification happens in Evaluate against the Chrome roots;
		// no application data is sent on this connection.
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
	}
	if suites != nil {
		cfg.CipherSuites, cfg.MaxVersion = suites, tls.VersionTLS12
	}
	conn, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return conn.(*tls.Conn).ConnectionState().PeerCertificates, nil
}

// evaluate checks the served chain and, if no trusted path exists, retries
// after following the AIA caIssuers URLs, as Chrome does.
func (c *Checker) evaluate(ctx context.Context, host string, sent []*x509.Certificate) Result {
	opts := Options{DNSName: host, Roots: c.Roots}
	res := Evaluate(sent, opts)
	if len(res.Paths) > 0 || c.NoAIA || len(sent) == 0 {
		return res
	}
	all := slices.Clone(sent)
	seen := map[string]bool{}
	const maxFetches = 8
	for i := 0; i < len(all) && len(seen) < maxFetches; i++ {
		for _, url := range all[i].IssuingCertificateURL {
			if seen[url] || len(seen) >= maxFetches {
				continue
			}
			seen[url] = true
			if cert, err := c.fetch(ctx, url); err == nil {
				all = append(all, cert)
			}
		}
		if retry := Evaluate(all, opts); len(retry.Paths) > 0 {
			retry.Reason += " (intermediate fetched via AIA; the server does not send a complete chain)"
			return retry
		}
	}
	return res
}

// fetch downloads one DER or PEM certificate. PKCS#7 bundles are not supported.
func (c *Checker) fetch(ctx context.Context, url string) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(body); block != nil {
		body = block.Bytes
	}
	return x509.ParseCertificate(body)
}
