package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = Execute(t.Context(), args, &out, &errb)
	return code, out.String(), errb.String()
}

// The exit codes are a public contract; changing one is a breaking change.
func TestExitCodesAreFrozen(t *testing.T) {
	want := map[string]int{
		"green": 0, "yellow": 1, "red": 2, "input": 3, "policy": 4, "config": 5, "internal": 6,
	}
	got := map[string]int{
		"green": ExitGreen, "yellow": ExitYellow, "red": ExitRed,
		"input": ExitInput, "policy": ExitPolicy, "config": ExitConfig, "internal": ExitInternal,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("exit code %s = %d, want %d", k, got[k], v)
		}
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := run(t, "version")
	if code != 0 || !strings.HasPrefix(out, "augur ") {
		t.Fatalf("version: code %d, stdout %q", code, out)
	}
}

func TestVersionFlagMatchesCommand(t *testing.T) {
	code, want, _ := run(t, "version")
	if code != 0 {
		t.Fatalf("version: code %d", code)
	}
	code, got, stderr := run(t, "--version")
	if code != 0 || got != want || stderr != "" {
		t.Fatalf("--version: code %d, stdout %q, stderr %q; want stdout %q", code, got, stderr, want)
	}
}

// TestExamplesAreRunnable runs the example pair the README quick start uses,
// with the same arguments, so the quick start cannot rot: the documented
// verdict is YELLOW and exit 1, and the policy validates.
func TestExamplesAreRunnable(t *testing.T) {
	code, out, stderr := run(t, "evaluate", "--alerts", "../../examples/alerts.json", "--policy", "../../examples/policy.yaml", "--now", "2026-01-15T12:00:00Z")
	if code != ExitYellow || !strings.HasPrefix(out, "OVERALL: YELLOW\n") || stderr != "" {
		t.Fatalf("evaluate examples: code %d, stdout %q, stderr %q", code, out, stderr)
	}
	code, _, stderr = run(t, "validate", "--policy", "../../examples/policy.yaml")
	if code != 0 || stderr != "" {
		t.Fatalf("validate example policy: code %d, stderr %q", code, stderr)
	}
}

func TestUsageErrorsExitConfig(t *testing.T) {
	cases := [][]string{
		{"nosuchcommand"},
		{"evaluate", "--policy", "p.yaml"},                                  // missing --alerts
		{"evaluate", "--alerts", "a", "--policy", "p", "--bogus"},           // unknown flag
		{"evaluate", "--alerts", "a", "--policy", "p", "--json", "--quiet"}, // exclusive
	}
	for _, args := range cases {
		code, out, errs := run(t, args...)
		if code != ExitConfig {
			t.Errorf("%v: exit = %d, want %d (stderr %q)", args, code, ExitConfig, errs)
		}
		if out != "" {
			t.Errorf("%v: stdout %q, want empty", args, out)
		}
	}
}

// A bare invocation has no verdict, so it must not exit 0 (GREEN). --help may.
func TestBareInvocationIsNotGreen(t *testing.T) {
	code, out, errs := run(t)
	if code != ExitConfig {
		t.Errorf("bare augur: exit = %d, want %d (stderr %q)", code, ExitConfig, errs)
	}
	if out != "" {
		t.Errorf("bare augur: stdout %q, want empty", out)
	}
	if code, _, _ := run(t, "--help"); code != 0 {
		t.Errorf("--help: exit = %d, want 0", code)
	}
}

// A panic must never surface as exit 2, which would read as RED.
func TestPanicExitsInternal(t *testing.T) {
	root := &cobra.Command{Use: "augur", RunE: func(*cobra.Command, []string) error { panic("boom") }}
	var out, errb bytes.Buffer
	code := execute(t.Context(), root, nil, &out, &errb)
	if code != ExitInternal {
		t.Fatalf("panic exit = %d, want %d", code, ExitInternal)
	}
	if !strings.Contains(errb.String(), "internal error") {
		t.Errorf("stderr %q should mention internal error", errb.String())
	}
}

func TestMarkRequiredReturnsErrorOnUnknownFlag(t *testing.T) {
	cmd := &cobra.Command{Use: "test"}
	cmd.Flags().String("present", "", "present flag")
	if err := markRequired(cmd, "present"); err != nil {
		t.Fatalf("markRequired(present): unexpected error %v", err)
	}
	if err := markRequired(cmd, "nonexistent"); err == nil {
		t.Fatal("markRequired(nonexistent): expected error, got nil")
	}
}

func TestReadCappedExactBoundary(t *testing.T) {
	p := t.TempDir() + "/exact.txt"
	if err := os.WriteFile(p, []byte("1234"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readCapped(p, 4); err != nil || string(got) != "1234" {
		t.Fatalf("readCapped exact = %q %v, want 1234 nil", got, err)
	}
	if _, err := readCapped(p, 3); err == nil {
		t.Fatal("readCapped over limit must fail")
	}
}
