package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestRunVersionAndBadArgs(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(t.Context(), []string{"version"}, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "augur ") {
		t.Fatalf("version: code=%d out=%q err=%q", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run(t.Context(), []string{"--unknown-flag"}, &out, &errb); code != 5 {
		t.Fatalf("bad flag: code=%d out=%q err=%q, want 5", code, out.String(), errb.String())
	}
}

func TestMainUsesExitSeam(t *testing.T) {
	oldArgs, oldExit := os.Args, exit
	code := -1
	os.Args = []string{"augur", "version"}
	exit = func(c int) { code = c }
	t.Cleanup(func() {
		os.Args = oldArgs
		exit = oldExit
	})
	main()
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
}
