// Command augur classifies Prometheus Alertmanager alerts as GREEN, YELLOW or RED.
package main

import (
	"context"
	"io"
	"os"

	"github.com/Hedronite/augur/internal/cli"
)

var exit = os.Exit

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return cli.Execute(ctx, args, stdout, stderr)
}

func main() {
	exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
