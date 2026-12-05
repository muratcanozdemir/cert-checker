// Command cert-checker reports whether TLS hosts are affected by Chrome's
// distrust of ECDSA P-256 CA keys.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"

	"github.com/muratcanozdemir/cert-checker/internal/cli"
)

// version is set by the release build.
var version = ""

func main() {
	if version == "" {
		version = "dev"
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			version = info.Main.Version // set by "go install ...@vX.Y.Z"
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, os.Args[1:], version, os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
