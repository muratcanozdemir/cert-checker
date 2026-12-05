package certchecker

import (
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/muratcanozdemir/cert-checker/internal/testpki"
)

func TestEvaluate(t *testing.T) {
	p256, p384 := elliptic.P256(), elliptic.P384()
	newCA := func(name string, curve elliptic.Curve, parent *testpki.CA) *testpki.CA {
		return testpki.Issue(t, name, testpki.Key(t, curve), parent, true)
	}
	leafOf := func(parent *testpki.CA) *x509.Certificate {
		return testpki.Issue(t, "leaf", testpki.Key(t, p256), parent, false).Cert
	}

	root384 := newCA("root384", p384, nil)
	root256 := newCA("root256", p256, nil)
	good := newCA("good", p384, root384)
	badInter := newCA("bad", p256, root384)
	underBadRoot := newCA("under-bad-root", p384, root256)
	stray := newCA("stray", p256, nil)

	// One intermediate key certified by both roots, giving two paths.
	key := testpki.Key(t, p384)
	crossA := testpki.Issue(t, "cross", key, root384, true)
	crossB := testpki.Issue(t, "cross", key, root256, true)

	roots := x509.NewCertPool()
	roots.AddCert(root384.Cert)
	roots.AddCert(root256.Cert)

	tests := []struct {
		name  string
		sent  []*x509.Certificate
		host  string
		want  Verdict
		paths int
	}{
		{"p256 leaf only", []*x509.Certificate{leafOf(good), good.Cert}, testpki.Host, NotAffected, 1},
		{"p256 intermediate", []*x509.Certificate{leafOf(badInter), badInter.Cert}, testpki.Host, Affected, 1},
		{"p256 root not sent", []*x509.Certificate{leafOf(underBadRoot), underBadRoot.Cert}, testpki.Host, Affected, 1},
		{"stray p256 ignored", []*x509.Certificate{leafOf(good), stray.Cert, good.Cert}, testpki.Host, NotAffected, 1},
		{"mixed cross-sign", []*x509.Certificate{leafOf(crossA), crossA.Cert, crossB.Cert}, testpki.Host, Review, 2},
		{"missing intermediate", []*x509.Certificate{leafOf(good)}, testpki.Host, Review, 0},
		{"wrong name", []*x509.Certificate{leafOf(good), good.Cert}, "other.test", Review, 0},
		{"nothing", nil, testpki.Host, Review, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.sent, Options{DNSName: tt.host, Roots: roots})
			if got.Verdict != tt.want || len(got.Paths) != tt.paths {
				t.Fatalf("got %s with %d paths (%s), want %s with %d",
					got.Verdict, len(got.Paths), got.Reason, tt.want, tt.paths)
			}
		})
	}
}

func TestWorse(t *testing.T) {
	if Worse("", NotAffected) != NotAffected || Worse(Affected, Review) != Affected ||
		Worse(NotAffected, Review) != Review || Worse(Review, "") != Review {
		t.Fatal("wrong ordering")
	}
}
