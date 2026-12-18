package certchecker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/muratcanozdemir/cert-checker/internal/rootstore"
)

// Verdict is the outcome for a chain or a host.
type Verdict string

// Verdicts, from best to worst.
const (
	NotAffected Verdict = "NOT_AFFECTED"
	Review      Verdict = "REVIEW"
	Affected    Verdict = "AFFECTED"
)

var rank = map[Verdict]int{NotAffected: 0, Review: 1, Affected: 2}

// Worse returns the more severe of two verdicts. The empty verdict is ignored.
func Worse(a, b Verdict) Verdict {
	if a == "" || (b != "" && rank[b] > rank[a]) {
		return b
	}
	return a
}

// Cert describes one certificate on a path.
type Cert struct {
	Subject string `json:"subject"`
	Key     string `json:"key"`
	Role    string `json:"role"` // leaf, intermediate or root
	P256CA  bool   `json:"p256_ca"`
}

// Result is the evaluation of one served chain.
type Result struct {
	Verdict Verdict  `json:"verdict"`
	Reason  string   `json:"reason"`
	Paths   [][]Cert `json:"paths,omitempty"`
}

// Options configures [Evaluate]. The Chrome change covers only chains to Chrome
// Root Store roots, so verdicts under other Roots report which CA keys are
// P-256, not what Chrome will block.
type Options struct {
	DNSName string
	Roots   *x509.CertPool // nil means the Chrome Root Store, not the system roots
	Now     time.Time      // zero means the current time
}

// Evaluate builds every path from sent[0] to a trusted root, using the other
// certificates as candidate intermediates, and checks the key of every CA on
// each path. Position on the path, not basicConstraints, decides what is a CA.
// The leaf key is not covered by the policy.
func Evaluate(sent []*x509.Certificate, opts Options) Result {
	if len(sent) == 0 {
		return Result{Verdict: Review, Reason: "no certificate received"}
	}
	roots, err := rootsOrChrome(opts.Roots)
	if err != nil {
		return Result{Verdict: Review, Reason: err.Error()}
	}
	inter := x509.NewCertPool()
	for _, c := range sent[1:] {
		inter.AddCert(c)
	}
	chains, err := sent[0].Verify(x509.VerifyOptions{
		DNSName:       opts.DNSName,
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   opts.Now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return Result{Verdict: Review, Reason: fmt.Sprintf("no trusted path: %v", err)}
	}

	var res Result
	affected := 0
	for _, chain := range chains {
		path := make([]Cert, len(chain))
		bad := false
		for i, c := range chain {
			role := "intermediate"
			switch i {
			case 0:
				role = "leaf"
			case len(chain) - 1:
				role = "root"
			}
			p256 := i > 0 && isP256(c)
			bad = bad || p256
			path[i] = Cert{Subject: c.Subject.String(), Key: keyName(c), Role: role, P256CA: p256}
		}
		if bad {
			affected++
		}
		res.Paths = append(res.Paths, path)
	}

	switch affected {
	case 0:
		res.Verdict, res.Reason = NotAffected, "no P-256 CA key on any trusted path"
	case len(chains):
		res.Verdict, res.Reason = Affected, "every trusted path has a P-256 CA key"
	default:
		res.Verdict = Review
		res.Reason = fmt.Sprintf("%d of %d trusted paths have a P-256 CA key", affected, len(chains))
	}
	return res
}

func isP256(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && k.Curve == elliptic.P256()
}

func keyName(c *x509.Certificate) string {
	if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
		return "ECDSA " + k.Curve.Params().Name
	}
	return c.PublicKeyAlgorithm.String()
}

// ChromeRoots returns the trust anchors of the embedded Chrome Root Store
// snapshot and its version. Per-root constraints are not applied.
func ChromeRoots() (*x509.CertPool, string, error) {
	store, err := rootstore.Load()
	if err != nil {
		return nil, "", err
	}
	return store.Pool(), store.Version, nil
}

func rootsOrChrome(roots *x509.CertPool) (*x509.CertPool, error) {
	if roots != nil {
		return roots, nil
	}
	pool, _, err := ChromeRoots()
	return pool, err
}
