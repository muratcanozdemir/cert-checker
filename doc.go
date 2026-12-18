// Package certchecker reports whether TLS certificate chains are affected by
// Chrome's planned distrust of ECDSA P-256 CA keys:
//
//	As of March 15, 2027, Chrome intends to stop trusting Certification
//	Authority (CA) keys using ECDSA P-256 (secp256r1) in certificate chains
//	that lead to a root included in the Chrome Root Store.
//
// The source is [Keeping HTTPS Connections Safe in Chrome], 2026-12-03, updated
// 2026-12-11. Locally trusted private PKIs are not blocked by this change.
//
// # Installation
//
//	go get github.com/muratcanozdemir/cert-checker
//
// The command-line tool is installed separately:
//
//	go install github.com/muratcanozdemir/cert-checker/cmd/cert-checker@latest
//
// # Usage
//
// To probe a live host, use [Checker.Check]. A failure to connect is reported
// in [Report.Error], and the verdict is then empty, so test the error first.
//
// To evaluate certificates you already hold, use [Evaluate] with the leaf
// first. It does not use the network.
//
// # Verdicts
//
//   - [NotAffected]: no P-256 CA key on any trusted path.
//   - [Affected]: every trusted path has a P-256 CA key.
//   - [Review]: paths disagree, there is no trusted path, or a probe was
//     inconclusive. Do not treat it as a pass.
//
// The leaf key is never counted.
//
// # How a host is checked
//
// [Checker.Check] makes a default handshake, then TLS 1.2 handshakes offering
// only ECDSA and only RSA cipher suites, to find servers with two certificates.
// For each, it builds every path to a Chrome root, downloading missing
// intermediates from AIA URLs, and checks each CA key including the root.
//
// # Limits
//
//   - The announcement does not explicitly say whether a root's own key counts,
//     or how cross-signed paths are handled. This package counts roots, and
//     reports disagreeing paths as [Review].
//   - With the default Chrome roots, a chain from a private CA is reported as
//     [Review], because there is no trusted path.
//   - The same key check applies to any roots you supply. With private roots,
//     [Affected] means a P-256 CA key is present, not that Chrome will block
//     the chain.
//   - Paths are built by Go, not by Chrome's verifier, and Root Store
//     constraints are not applied.
//   - Dual certificates are not probed on TLS 1.3-only servers.
//   - Only one resolved address is contacted per handshake.
//   - AIA downloads follow URLs found in server certificates. Set
//     [Checker.NoAIA] when scanning untrusted hosts from a sensitive network.
//   - The Root Store is a snapshot taken when the module version was released.
//
// # Stability
//
// The module is below v1, so the API may change between minor versions.
//
// [Keeping HTTPS Connections Safe in Chrome]: https://blog.google/security/keeping-https-connections-safe-in-chrome/
package certchecker
