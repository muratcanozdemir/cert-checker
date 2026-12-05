package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/muratcanozdemir/cert-checker/internal/check"
	"github.com/muratcanozdemir/cert-checker/internal/probe"
)

func TestExitCode(t *testing.T) {
	ok := probe.Report{Verdict: check.NotAffected}
	bad := probe.Report{Verdict: check.Affected}
	rev := probe.Report{Verdict: check.Review}
	failed := probe.Report{Error: "boom"}
	for _, tt := range []struct {
		in   []probe.Report
		want int
	}{
		{[]probe.Report{ok}, ExitNotAffected},
		{[]probe.Report{ok, rev}, ExitReview},
		{[]probe.Report{rev, failed}, ExitError},
		{[]probe.Report{failed, bad}, ExitAffected},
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
