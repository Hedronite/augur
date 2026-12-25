package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"
)

// version is set at build time with -ldflags "-X github.com/Hedronite/augur/internal/cli.version=...".
var version = "dev"

// Execute runs augur with args and returns the process exit code. It never
// panics: a panic inside a command is recovered and reported as ExitInternal,
// so a crash can never be read as a RED verdict.
func Execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return execute(ctx, newRoot(ctx), args, stdout, stderr)
}

func execute(ctx context.Context, root *cobra.Command, args []string, stdout, stderr io.Writer) (code int) {
	defer func() {
		if r := recover(); r != nil {
			code = ExitInternal
			if _, err := fmt.Fprintf(stderr, "augur: internal error: %v\n", r); err != nil {
				return
			}
		}
	}()

	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return ExitGreen
	}
	if ee, ok := errors.AsType[*exitError](err); ok {
		// A verdict exit (0 to 2) and an error whose detail was already
		// written (empty msg) print nothing here.
		if ee.msg != "" {
			if _, werr := fmt.Fprintf(stderr, "augur: %s\n", ee.msg); werr != nil {
				return ExitInternal
			}
		}
		return ee.code
	}
	// Anything else is a usage error from the flag parser: unknown command or flag, missing flag.
	if _, werr := fmt.Fprintf(stderr, "augur: %s\nRun 'augur --help' for usage.\n", err); werr != nil {
		return ExitInternal
	}
	return ExitConfig
}

func markRequired(cmd *cobra.Command, names ...string) error {
	for _, name := range names {
		if err := cmd.MarkFlagRequired(name); err != nil {
			return err
		}
	}
	return nil
}

func newRoot(ctx context.Context) *cobra.Command {
	root := &cobra.Command{
		Use:           "augur",
		Short:         "Classify Alertmanager alerts as GREEN, YELLOW or RED",
		Long:          "Augur reads alerts from Prometheus Alertmanager and classifies them as GREEN, YELLOW or RED, with machine-readable reasons. It only advises: it never silences, acknowledges or routes alerts.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		// --version prints the same line as the version command.
		Version: version,
		// A bare "augur" must not exit 0: that would read as GREEN with no verdict.
		RunE: func(*cobra.Command, []string) error {
			return &exitError{code: ExitConfig, msg: "no command given; run 'augur --help' for usage"}
		},
	}
	root.SetVersionTemplate("augur {{.Version}}\n")
	root.AddCommand(newEvaluate(), newValidate(), newServe(ctx), newVersion())
	return root
}

func newEvaluate() *cobra.Command {
	var alerts, policy, now string
	var asJSON, quiet bool
	var validFor int
	cmd := &cobra.Command{
		Use:   "evaluate --alerts FILE --policy FILE [--now RFC3339] [--valid-for SECONDS] [--json|--quiet]",
		Short: "Classify one saved Alertmanager alert set",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runEvaluate(cmd, alerts, policy, now, validFor, asJSON, quiet)
		},
	}
	cmd.Flags().StringVar(&alerts, "alerts", "", "file holding the Alertmanager v2 /api/v2/alerts response")
	cmd.Flags().StringVar(&policy, "policy", "", "policy file (augur.policy/v0, YAML)")
	cmd.Flags().StringVar(&now, "now", "", "evaluation time as RFC3339; defaults to the wall clock")
	cmd.Flags().IntVar(&validFor, "valid-for", defaultValidFor, "whole seconds the verdict stands for (valid_for), at least 1")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the verdict document alone on stdout")
	cmd.Flags().BoolVar(&quiet, "quiet", false, "print nothing; only set the exit code")
	cmd.MarkFlagsMutuallyExclusive("json", "quiet")
	if err := markRequired(cmd, "alerts", "policy"); err != nil {
		cmd.RunE = func(*cobra.Command, []string) error { return &exitError{code: ExitInternal, msg: err.Error()} }
	}
	return cmd
}

func newValidate() *cobra.Command {
	var policy string
	var quiet bool
	cmd := &cobra.Command{
		Use:   "validate --policy FILE [--quiet]",
		Short: "Check a policy file and report every error",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return runValidate(cmd, policy, quiet) },
	}
	cmd.Flags().StringVar(&policy, "policy", "", "policy file (augur.policy/v0, YAML)")
	cmd.Flags().BoolVar(&quiet, "quiet", false, "print nothing on success; only set the exit code")
	if err := markRequired(cmd, "policy"); err != nil {
		cmd.RunE = func(*cobra.Command, []string) error { return &exitError{code: ExitInternal, msg: err.Error()} }
	}
	return cmd
}

func newServe(ctx context.Context) *cobra.Command {
	var policy, alertmanager, out string
	var interval time.Duration
	cmd := &cobra.Command{
		Use:   "serve --policy FILE --alertmanager URL --out FILE [--interval 30s]",
		Short: "Poll Alertmanager and write each verdict to a file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runServe(ctx, cmd, policy, alertmanager, out, interval)
		},
	}
	cmd.Flags().StringVar(&policy, "policy", "", "policy file (augur.policy/v0, YAML)")
	cmd.Flags().StringVar(&alertmanager, "alertmanager", "", "Alertmanager base URL; must be loopback")
	cmd.Flags().StringVar(&out, "out", "", "file the verdict is written to, atomically")
	cmd.Flags().DurationVar(&interval, "interval", 30*time.Second, "poll interval")
	if err := markRequired(cmd, "policy", "alertmanager", "out"); err != nil {
		cmd.RunE = func(*cobra.Command, []string) error { return &exitError{code: ExitInternal, msg: err.Error()} }
	}
	return cmd
}

func newVersion() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the augur version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "augur %s\n", version); err != nil {
				return &exitError{code: ExitInternal, msg: fmt.Sprintf("cannot write version: %v", err)}
			}
			return nil
		},
	}
}
