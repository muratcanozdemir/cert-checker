# cert-checker

Reports whether TLS hosts are affected by Chrome's planned distrust of ECDSA
P-256 CA keys:

> As of March 15, 2027, Chrome intends to stop trusting Certification Authority
> (CA) keys using ECDSA P-256 (secp256r1) in certificate chains that lead to a
> root included in the Chrome Root Store.

— [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/), 2026-12-03, updated 2026-12-11

Locally trusted private PKIs are not blocked by this change.

Library and API documentation: <https://muratcanozdemir.github.io/cert-checker/>

## Install

    go install github.com/muratcanozdemir/cert-checker/cmd/cert-checker@latest

Release binaries are attached to GitHub releases.

## Use

    cert-checker example.com internal.example.com:8443
    cert-checker -json -f hosts.txt

| Exit | Meaning |
|------|---------|
| 0 | `NOT_AFFECTED`: no P-256 CA key on any trusted path |
| 2 | `AFFECTED`: every trusted path has one |
| 3 | `REVIEW`: paths disagree, no trusted path, or a probe was inconclusive |
| 1 | error (bad usage, unreachable host) |

In a batch, `AFFECTED` wins over errors, and errors win over `REVIEW`.

## How it decides

1. Connects up to three times: a default handshake, then TLS 1.2 with only ECDSA
   and only RSA cipher suites, to find dual-certificate setups.
2. Builds every path to a root in the embedded Chrome Root Store, downloading
   missing intermediates from AIA URLs.
3. Checks each CA key on each path, including the root. The leaf key is ignored.

## Limits

- The Chrome announcement does not explicitly say whether a root's own key
  counts, or how cross-signed alternate paths are handled. This tool counts
  roots (the output shows which certificate matched) and reports disagreeing
  paths as `REVIEW`.
- The command reports chains from private CAs as `REVIEW` (no trusted path),
  because it cannot tell them from broken public chains. If you know the CA is
  private, this Chrome change does not block it.
- The library applies the same key check to any roots you supply. With private
  roots, `AFFECTED` means a P-256 CA key is present, not that Chrome will block
  the chain.
- Paths are built by Go, not by Chrome's verifier. Root Store constraints are not
  applied.
- Dual-certificate selection is not probed for TLS 1.3-only servers.
- Only one resolved address is contacted for each handshake.
- AIA downloads follow URLs found in the server's certificates. Use `-no-aia`
  when scanning untrusted hosts from a sensitive network.
- The Root Store is a snapshot (`cert-checker -version`). Refresh it with
  `make update-rootstore`; its data comes from Chromium.

## Develop

    make test lint vuln build

## Release

    git tag v0.1.0 && git push origin v0.1.0

The release workflow runs GoReleaser.

## License

MIT, see [LICENSE](LICENSE). The Root Store data in `internal/rootstore` comes
from Chromium and is covered by Chromium's BSD-style license.
