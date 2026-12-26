package serve

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hedronite/augur/internal/deadman"
	"github.com/Hedronite/augur/internal/model"
)

type stubNetErr struct{ timeout bool }

func (e stubNetErr) Error() string   { return "net" }
func (e stubNetErr) Timeout() bool   { return e.timeout }
func (e stubNetErr) Temporary() bool { return false }

func TestServeClientContracts(t *testing.T) {
	if got := (&PollError{Kind: KindTimeout}).Error(); got != "poll failed: timeout" {
		t.Fatalf("PollError.Error() = %q", got)
	}
	if DefaultInterval != 30*time.Second {
		t.Fatalf("DefaultInterval = %v, want 30s", DefaultInterval)
	}
	if got := RequestTimeout(10 * time.Second); got != 5*time.Second {
		t.Fatalf("RequestTimeout(10s) = %v, want 5s", got)
	}
	if got := RequestTimeout(20 * time.Second); got != 10*time.Second {
		t.Fatalf("RequestTimeout(20s) = %v, want 10s", got)
	}
	if got := RequestTimeout(40 * time.Second); got != 10*time.Second {
		t.Fatalf("RequestTimeout(40s) = %v, want 10s", got)
	}
	if got := classify(context.Background(), stubNetErr{timeout: true}); got != KindTimeout {
		t.Fatalf("timeout net.Error classified as %q", got)
	}
	if got := classify(context.Background(), stubNetErr{timeout: false}); got != KindConnect {
		t.Fatalf("non-timeout net.Error classified as %q", got)
	}
	// Redirect and status exact boundaries: 299=status, 300=redirect, 399=redirect, 400=status.
	for code, want := range map[int]string{
		299: KindStatus, 300: KindRedirect, 399: KindRedirect, 400: KindStatus,
	} {
		resp := &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(""))}
		_, err := readResponseBody(context.Background(), resp)
		if pe, ok := errors.AsType[*PollError](err); !ok || pe.Kind != want {
			t.Fatalf("status %d: err=%v, want %q", code, err, want)
		}
	}
	// Exact MaxBody ContentLength and body length boundaries.
	exactBody := make([]byte, MaxBody)
	respExact := &http.Response{StatusCode: http.StatusOK, ContentLength: MaxBody, Body: io.NopCloser(bytes.NewReader(exactBody))}
	if got, err := readResponseBody(context.Background(), respExact); err != nil || len(got) != MaxBody {
		t.Fatalf("exact MaxBody: len=%d err=%v", len(got), err)
	}
	respOverCL := &http.Response{StatusCode: http.StatusOK, ContentLength: MaxBody + 1, Body: io.NopCloser(strings.NewReader(""))}
	if _, err := readResponseBody(context.Background(), respOverCL); err == nil {
		t.Fatal("ContentLength > MaxBody must fail")
	}
	respOverBody := &http.Response{StatusCode: http.StatusOK, ContentLength: -1, Body: io.NopCloser(bytes.NewReader(make([]byte, MaxBody+1)))}
	if _, err := readResponseBody(context.Background(), respOverBody); err == nil {
		t.Fatal("body > MaxBody must fail")
	}
}

func TestServeLoopAndResumeContracts(t *testing.T) {
	// logStartupCleanup: 0 stray temp files logs nothing; 1 stray logs removed_temp_files.
	dir := t.TempDir()
	var logs bytes.Buffer
	s := &server{
		cfg: Config{Out: filepath.Join(dir, "verdict.json")},
		d:   Deps{Logger: slog.New(slog.NewJSONHandler(&logs, nil))},
	}
	s.logStartupCleanup()
	if logs.Len() != 0 {
		t.Fatalf("clean dir should not log, got %s", logs.String())
	}
	if err := validateLoopbackHost("::1%lo0"); !errors.Is(err, errHostNotLiteral) {
		t.Fatalf("zoned loopback err = %v, want not-a-name refusal", err)
	}
	if err := os.WriteFile(filepath.Join(dir, tmpPrefix+"stray"+tmpSuffix), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.logStartupCleanup()
	if !strings.Contains(logs.String(), `"removed_temp_files":1`) {
		t.Fatalf("expected removed_temp_files:1, got %s", logs.String())
	}

	// logTracker skips duplicate state/reasons and logs transitions.
	logs.Reset()
	st := deadman.State{Severity: model.Yellow, Reasons: []model.Reason{model.ReasonWatchdogMissing}}
	s.logTracker(st)
	s.logTracker(st)
	if strings.Count(logs.String(), `"msg":"deadman"`) != 1 {
		t.Fatalf("duplicate tracker state logged twice: %s", logs.String())
	}
	st2 := deadman.State{Severity: model.Yellow, Reasons: []model.Reason{model.ReasonAlertmanagerUnreachable}}
	s.logTracker(st2)
	if strings.Count(logs.String(), `"msg":"deadman"`) != 2 {
		t.Fatalf("changed tracker reasons not logged: %s", logs.String())
	}

	// DropStaleWatchdog exact boundary: elapsed == window stays, elapsed > window drops.
	t0 := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	w := model.Watchdog{AlertName: "Watchdog", DeadmanWindow: 5 * time.Minute}
	atEdge := model.Snapshot{Alerts: []model.Alert{{Labels: map[string]string{"alertname": "Watchdog"}, UpdatedAt: t0.Add(-5 * time.Minute)}}}
	if _, stale := DropStaleWatchdog(atEdge, w, t0); stale {
		t.Fatal("watchdog at exact window edge must not be dropped")
	}
	pastEdge := model.Snapshot{Alerts: []model.Alert{{Labels: map[string]string{"alertname": "Watchdog"}, UpdatedAt: t0.Add(-5*time.Minute - time.Nanosecond)}}}
	if _, stale := DropStaleWatchdog(pastEdge, w, t0); !stale {
		t.Fatal("watchdog 1ns past window must be dropped")
	}

	// MergeDeadman keeps watchdog_only when still GREEN, drops it otherwise.
	base := model.Verdict{Overall: model.Green, Reasons: []model.Reason{model.ReasonWatchdogOnly}}
	kept := MergeDeadman(base, deadman.State{Severity: model.Green})
	if len(kept.Reasons) != 1 || kept.Reasons[0] != model.ReasonWatchdogOnly {
		t.Fatalf("GREEN merge dropped watchdog_only: %+v", kept)
	}
	dropped := MergeDeadman(base, deadman.State{Severity: model.Yellow, Reasons: []model.Reason{model.ReasonWatchdogMissing}})
	for _, r := range dropped.Reasons {
		if r == model.ReasonWatchdogOnly {
			t.Fatalf("YELLOW merge must drop watchdog_only: %+v", dropped)
		}
	}

	// readPrior exact MaxVerdictBytes boundary.
	exactPath := filepath.Join(dir, "exact.json")
	if err := os.WriteFile(exactPath, make([]byte, MaxVerdictBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readPrior(exactPath); err != nil || len(got) != MaxVerdictBytes {
		t.Fatalf("readPrior exact cap: len=%d err=%v", len(got), err)
	}
	overPath := filepath.Join(dir, "over.json")
	if err := os.WriteFile(overPath, make([]byte, MaxVerdictBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrior(overPath); err == nil {
		t.Fatal("readPrior over cap must fail")
	}

	// validPriorVerdict and priorDeadmanInstant edge cases.
	lastOK := t0.Add(-time.Minute)
	var valid priorVerdict
	valid.APIVersion = model.VerdictAPIVersion
	valid.TimeSource = model.TimeWall
	valid.GeneratedAt = t0
	valid.Watchdog.Seen = true
	valid.Sources = make([]struct {
		ID     string            `json:"id"`
		State  model.SourceState `json:"state"`
		LastOK *time.Time        `json:"last_ok"`
	}, 1)
	valid.Sources[0].ID = SourceID
	valid.Sources[0].State = model.SourceUnreachable
	valid.Sources[0].LastOK = &lastOK
	if !validPriorVerdict(valid) {
		t.Fatal("valid prior verdict rejected")
	}
	if got := priorDeadmanInstant(valid); !got.Equal(t0) {
		t.Fatalf("seen watchdog should use GeneratedAt, got %v", got)
	}
	valid.Watchdog.Seen = false
	if got := priorDeadmanInstant(valid); !got.Equal(lastOK) {
		t.Fatalf("unseen unreachable watchdog should use LastOK, got %v", got)
	}
	badSrc := valid
	badSrc.Sources = append(valid.Sources[:0:0], valid.Sources[0])
	badSrc.Sources[0].ID = "other"
	if validPriorVerdict(badSrc) {
		t.Fatal("wrong source id must be rejected")
	}

}

type staticDoer struct{ body string }

func (d staticDoer) Do(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(d.body))}, nil
}

func TestServePollBoundariesAndWriteErrorLog(t *testing.T) {
	t0 := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	u, err := ParseAlertmanagerURL("http://127.0.0.1:9093")
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	writeErr := error(nil)
	s := newServer(Config{
		URL: u, Out: filepath.Join(t.TempDir(), "verdict.json"), Interval: 30 * time.Second, Version: "dev",
	}, fillDefaultDeps(Deps{
		Now:    func() time.Time { return t0 },
		Client: staticDoer{body: "[]"},
		Write:  func(string, []byte) error { return writeErr },
		Logger: slog.New(slog.NewJSONHandler(&logs, nil)),
	}))

	// Measure rendered verdict byte length, then test exact boundary vs -1.
	sample, err := renderBytes(s.verdict(model.Snapshot{}, "", t0))
	if err != nil {
		t.Fatal(err)
	}
	// Reset tracker/lastOK so the exact-length poll renders identical bytes.
	s = newServer(s.cfg, s.d)
	origLimit := verdictLimit
	t.Cleanup(func() { verdictLimit = origLimit })
	verdictLimit = len(sample)
	if err := s.poll(context.Background()); err != nil {
		t.Fatalf("exact verdictLimit poll failed: %v", err)
	}
	if strings.Contains(logs.String(), `"write":"failed"`) {
		t.Fatalf("successful write must not log write:failed: %s", logs.String())
	}

	writeErr = errors.New("disk full")
	logs.Reset()
	if err := s.poll(context.Background()); err != nil {
		t.Fatalf("write error must not stop poll: %v", err)
	}
	if !strings.Contains(logs.String(), `"write":"failed"`) {
		t.Fatalf("failed write must log write:failed: %s", logs.String())
	}

	verdictLimit = len(sample) - 1
	if err := s.poll(context.Background()); !errors.Is(err, ErrVerdictTooLarge) {
		t.Fatalf("verdictLimit-1 poll err = %v, want ErrVerdictTooLarge", err)
	}
}
