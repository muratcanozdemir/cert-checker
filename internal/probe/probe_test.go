package probe

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/muratcanozdemir/cert-checker/internal/check"
	"github.com/muratcanozdemir/cert-checker/internal/testpki"
)

func TestSplitTarget(t *testing.T) {
	for in, want := range map[string][2]string{
		"example.com":      {"example.com", "443"},
		"example.com:8443": {"example.com", "8443"},
		"::1":              {"::1", "443"},
		"[::1]":            {"::1", "443"},
		"[::1]:8443":       {"::1", "8443"},
	} {
		h, p, err := SplitTarget(in)
		if err != nil || h != want[0] || p != want[1] {
			t.Errorf("%q: got %q %q %v", in, h, p, err)
		}
	}
	for _, in := range []string{"", "https://example.com", "host:", ":443"} {
		if _, _, err := SplitTarget(in); err == nil {
			t.Errorf("%q: want error", in)
		}
	}
}

// serve starts a TLS server for the chain and returns its address.
func serve(t *testing.T, leaf *testpki.CA, extra ...*x509.Certificate) string {
	t.Helper()
	chain := tls.Certificate{Certificate: [][]byte{leaf.Cert.Raw}, PrivateKey: leaf.Key}
	for _, c := range extra {
		chain.Certificate = append(chain.Certificate, c.Raw)
	}
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = &tls.Config{Certificates: []tls.Certificate{chain}, MinVersion: tls.VersionTLS12}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func TestCheck(t *testing.T) {
	root := testpki.Issue(t, "root", testpki.Key(t, elliptic.P384()), nil, true)
	inter := testpki.Issue(t, "inter", testpki.Key(t, elliptic.P256()), root, true)
	leaf := testpki.Issue(t, "leaf", testpki.Key(t, elliptic.P384()), inter, false)
	roots := x509.NewCertPool()
	roots.AddCert(root.Cert)
	// The test certificate has a DNS name only, so evaluate the handshake
	// result against that name rather than the listener IP.
	c := &Checker{Roots: roots, Timeout: 5 * time.Second, NoAIA: true}

	addr := serve(t, leaf, inter.Cert)
	sent, err := c.handshake(context.Background(), testpki.Host, addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.evaluate(context.Background(), testpki.Host, sent); got.Verdict != check.Affected {
		t.Fatalf("got %s: %s", got.Verdict, got.Reason)
	}

	// Through Check, the IP does not match the name: fail closed.
	rep := c.Check(context.Background(), addr)
	if rep.Verdict != check.Review || rep.Error != "" {
		t.Fatalf("got %+v", rep)
	}
	// ECDSA-only server: the RSA probe is refused and only noted.
	if len(rep.Probes) != 2 || len(rep.Notes) != 1 {
		t.Fatalf("probes %d, notes %v", len(rep.Probes), rep.Notes)
	}
}

func TestCheckFetchesMissingIntermediate(t *testing.T) {
	root := testpki.Issue(t, "root", testpki.Key(t, elliptic.P384()), nil, true)
	inter := testpki.Issue(t, "inter", testpki.Key(t, elliptic.P384()), root, true)
	aia := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(inter.Cert.Raw)
	}))
	defer aia.Close()
	leaf := testpki.Issue(t, "leaf", testpki.Key(t, elliptic.P384()), inter, false)
	// Add the URL to the parsed copy; signature checks use the raw bytes.
	leaf.Cert.IssuingCertificateURL = []string{aia.URL}
	roots := x509.NewCertPool()
	roots.AddCert(root.Cert)

	c := &Checker{Roots: roots, Timeout: 5 * time.Second}
	got := c.evaluate(context.Background(), testpki.Host, []*x509.Certificate{leaf.Cert})
	if got.Verdict != check.NotAffected {
		t.Fatalf("got %s: %s", got.Verdict, got.Reason)
	}
}

func TestCheckUnreachable(t *testing.T) {
	c := &Checker{Timeout: time.Second}
	if rep := c.Check(context.Background(), "127.0.0.1:1"); rep.Error == "" || rep.Verdict != "" {
		t.Fatalf("got %+v", rep)
	}
}
