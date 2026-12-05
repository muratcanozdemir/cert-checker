// Package rootstore holds a snapshot of the Chrome Root Store.
//
// The two data files are copied unmodified from the Chromium source tree
// (net/data/ssl/chrome_root_store). Refresh them with "make update-rootstore".
// Per-root constraints in the textproto are not applied.
package rootstore

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
)

//go:embed root_store.certs
var certsPEM []byte

//go:embed root_store.textproto
var textproto string

var (
	versionRE = regexp.MustCompile(`(?m)^version_major:\s*(\d+)`)
	anchorRE  = regexp.MustCompile(`(?m)^trust_anchors\s*\{\s*(?:#[^\n]*\n\s*)*sha256_hex:\s*"([0-9a-f]{64})"`)
)

// Store is the set of Chrome trust anchors.
type Store struct {
	Version string
	Roots   []*x509.Certificate
}

// Pool returns the trust anchors as a certificate pool.
func (s *Store) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range s.Roots {
		pool.AddCert(c)
	}
	return pool
}

// Load parses the embedded snapshot. It fails if any listed trust anchor has no
// parsable certificate, so a bad update cannot silently shrink the store.
func Load() (*Store, error) {
	v := versionRE.FindStringSubmatch(textproto)
	if v == nil {
		return nil, errors.New("rootstore: no version_major")
	}
	want := map[string]bool{}
	for _, m := range anchorRE.FindAllStringSubmatch(textproto, -1) {
		want[m[1]] = true
	}
	if len(want) == 0 {
		return nil, errors.New("rootstore: no trust anchors listed")
	}

	s := &Store{Version: v[1]}
	for rest := certsPEM; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sum := sha256.Sum256(block.Bytes)
		key := hex.EncodeToString(sum[:])
		if !want[key] {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("rootstore: anchor %s: %w", key, err)
		}
		s.Roots = append(s.Roots, c)
		delete(want, key)
	}
	if len(want) != 0 {
		return nil, fmt.Errorf("rootstore: %d listed anchors have no certificate", len(want))
	}
	return s, nil
}
