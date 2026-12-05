// Package cli implements the cert-checker command.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/muratcanozdemir/cert-checker/internal/check"
	"github.com/muratcanozdemir/cert-checker/internal/probe"
	"github.com/muratcanozdemir/cert-checker/internal/rootstore"
)

// Exit codes.
const (
	ExitNotAffected = 0
	ExitError       = 1
	ExitAffected    = 2
	ExitReview      = 3
)

const policy = `Chrome policy (2026-12-03): "As of March 15, 2027, Chrome intends to stop trusting
Certification Authority (CA) keys using ECDSA P-256 (secp256r1)."`

// Run executes the command and returns the exit code.
func Run(ctx context.Context, args []string, version string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cert-checker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		file    = fs.String("f", "", "read targets from `file`, one per line (- for stdin)")
		asJSON  = fs.Bool("json", false, "write JSON")
		timeout = fs.Duration("timeout", 10*time.Second, "timeout per connection or download")
		jobs    = fs.Int("concurrency", 8, "targets checked in parallel")
		noAIA   = fs.Bool("no-aia", false, "do not download missing intermediates")
		showVer = fs.Bool("version", false, "print version")
	)
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, "usage: cert-checker [flags] host[:port]...\n\n")
		fs.PrintDefaults()
		_, _ = fmt.Fprint(stderr, "\nexit status: 0 not affected, 2 affected, 3 review required, 1 error\n")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return ExitError
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintln(stderr, "cert-checker:", err)
		return ExitError
	}

	store, err := rootstore.Load()
	if err != nil {
		return fail(err)
	}
	if *showVer {
		_, _ = fmt.Fprintf(stdout, "cert-checker %s (Chrome Root Store %s)\n", version, store.Version)
		return 0
	}

	targets := fs.Args()
	if *file != "" {
		more, err := readTargets(*file, stdin)
		if err != nil {
			return fail(err)
		}
		targets = append(targets, more...)
	}
	if len(targets) == 0 {
		fs.Usage()
		return ExitError
	}
	if *jobs < 1 || *timeout <= 0 {
		return fail(errors.New("-concurrency and -timeout must be positive"))
	}

	checker := &probe.Checker{Roots: store.Pool(), Timeout: *timeout, NoAIA: *noAIA}
	reports := make([]probe.Report, len(targets))
	sem := make(chan struct{}, *jobs)
	var wg sync.WaitGroup
	for i, t := range targets {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			reports[i] = checker.Check(ctx, t)
		})
	}
	wg.Wait()

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(struct {
			RootStore string         `json:"chrome_root_store_version"`
			Results   []probe.Report `json:"results"`
		}{store.Version, reports})
	} else {
		err = writeText(stdout, store.Version, reports)
	}
	if err != nil {
		return fail(err)
	}
	return exitCode(reports)
}

// exitCode reports AFFECTED over errors, and errors over REVIEW.
func exitCode(reports []probe.Report) int {
	var worst check.Verdict
	failed := false
	for _, r := range reports {
		worst = check.Worse(worst, r.Verdict)
		failed = failed || r.Error != ""
	}
	switch {
	case worst == check.Affected:
		return ExitAffected
	case failed:
		return ExitError
	case worst == check.Review:
		return ExitReview
	}
	return ExitNotAffected
}

func readTargets(name string, stdin io.Reader) (targets []string, err error) {
	r := stdin
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // the user names the file
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			targets = append(targets, line)
		}
	}
	return targets, sc.Err()
}

func writeText(w io.Writer, storeVersion string, reports []probe.Report) error {
	var b strings.Builder
	for _, r := range reports {
		if r.Error != "" {
			fmt.Fprintf(&b, "%s: ERROR: %q\n\n", r.Target, r.Error)
			continue
		}
		fmt.Fprintf(&b, "%s: %s\n", r.Target, r.Verdict)
		for _, p := range r.Probes {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", p.Name, p.Verdict, p.Reason)
			for n, path := range p.Paths {
				fmt.Fprintf(&b, "    path %d\n", n+1)
				for _, c := range path {
					mark := ""
					if c.P256CA {
						mark = "  <-- P-256 CA"
					}
					// Subjects come from the server: quote control characters.
					fmt.Fprintf(&b, "      %-12s %-12s %q%s\n", c.Role, c.Key, c.Subject, mark)
				}
			}
		}
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "  note: %q\n", n)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "%s\nChrome Root Store version %s.\n", policy, storeVersion)
	_, err := io.WriteString(w, b.String())
	return err
}
