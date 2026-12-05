package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	certchecker "github.com/muratcanozdemir/cert-checker"
)

func TestExitCode(t *testing.T) {
	ok := certchecker.Report{Verdict: certchecker.NotAffected}
	bad := certchecker.Report{Verdict: certchecker.Affected}
	rev := certchecker.Report{Verdict: certchecker.Review}
	failed := certchecker.Report{Error: "boom"}
	for _, tt := range []struct {
		in   []certchecker.Report
		want int
	}{
		{[]certchecker.Report{ok}, ExitNotAffected},
		{[]certchecker.Report{ok, rev}, ExitReview},
		{[]certchecker.Report{rev, failed}, ExitError},
		{[]certchecker.Report{failed, bad}, ExitAffected},
	} {
		if got := exitCode(tt.in); got != tt.want {
			t.Errorf("%+v: got %d want %d", tt.in, got, tt.want)
		}
	}
}

func TestRunUsageErrorsExitOne(t *testing.T) {
	// Exit 2 means AFFECTED, so bad usage must never return it.
	for _, args := range [][]string{{"-nope"}, {}, {"-concurrency", "0", "x"}} {
		var out, errOut bytes.Buffer
		if got := Run(context.Background(), args, "test", strings.NewReader(""), &out, &errOut); got != ExitError {
			t.Errorf("%v: got %d", args, got)
		}
	}
}

func TestReadTargets(t *testing.T) {
	got, err := readTargets("-", strings.NewReader("# list\n a.test \n\nb.test:8443 # x\n"))
	if err != nil || strings.Join(got, ",") != "a.test,b.test:8443" {
		t.Fatalf("got %v %v", got, err)
	}
}
