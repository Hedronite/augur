package engine_test

import (
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/Hedronite/augur/internal/engine"
	"github.com/Hedronite/augur/internal/model"
)

var now = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

func eq(v string) model.Matcher { return model.Matcher{Equals: v} }

// testPolicy mirrors the shape of examples/policy.yaml, built in Go so the
// engine tests do not depend on the policy parser.
func testPolicy(replicas []string) model.Policy {
	return model.Policy{
		Default:             model.Yellow,
		HostLabel:           "host",
		ReplicaLabel:        "replica",
		Replicas:            replicas,
		Watchdog:            model.Watchdog{AlertName: "Watchdog", DeadmanWindow: 5 * time.Minute},
		NodeExporterRedHold: 10 * time.Minute,
		FirstClassHosts:     []string{"host-a", "host-b"},
		Rules: []model.Rule{
			{ID: "peer-prom-down", Match: model.Match{"alertname": eq("PeerPrometheusDown")}, Severity: model.Yellow},
			{ID: "node-exporter-down", Match: model.Match{"alertname": eq("NodeExporterDown")}, Severity: model.Yellow,
				Escalate: &model.Escalate{After: 10 * time.Minute, Hosts: model.HostsFirstClass}},
			{ID: "disk", Match: model.Match{"alertname": eq("DiskSpaceCritical")}, Severity: model.Red},
		},
		Holds: []model.Hold{
			{ID: "kube-dark", Match: model.Match{"port": eq("6443")}, Kind: model.HoldExpectedDark},
			{ID: "maint", Match: model.Match{"host": eq("host-e")}, Kind: model.HoldAnnouncedDark, ExpiresAt: now},
		},
		SHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	}
}

func alert(name, host string, startsAgo time.Duration, extra ...string) model.Alert {
	labels := map[string]string{"alertname": name}
	if host != "" {
		labels["host"] = host
	}
	for i := 0; i+1 < len(extra); i += 2 {
		labels[extra[i]] = extra[i+1]
	}
	return model.Alert{
		Name: name, Labels: labels, State: model.StateActive,
		StartsAt: now.Add(-startsAgo), UpdatedAt: now.Add(-time.Minute),
	}
}

func snap(as ...model.Alert) model.Snapshot {
	ok := now
	return model.Snapshot{SourceID: "file", State: model.SourceOK, LastOK: &ok, Alerts: as}
}

func watchdog() model.Alert { return alert("Watchdog", "host-a", 24*time.Hour) }

func find(t *testing.T, v model.Verdict, name string) model.VerdictAlert {
	t.Helper()
	for _, a := range v.Alerts {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("no alert %q in verdict", name)
	return model.VerdictAlert{}
}

func has(rs []model.Reason, r model.Reason) bool {
	return slices.Contains(rs, r)
}

// The hold is "past" at exactly node_exporter_red_hold.
func TestEscalationEdge(t *testing.T) {
	cases := []struct {
		ago  time.Duration
		want model.Severity
		why  model.Reason
	}{
		{10*time.Minute - time.Nanosecond, model.Yellow, model.ReasonNodeExporterWithinHold},
		{10 * time.Minute, model.Red, model.ReasonNodeExporterSingleView},
		{10*time.Minute + time.Nanosecond, model.Red, model.ReasonNodeExporterSingleView},
	}
	for _, c := range cases {
		v := engine.Evaluate(snap(watchdog(), alert("NodeExporterDown", "host-a", c.ago)), testPolicy(nil), now)
		a := find(t, v, "NodeExporterDown")
		if a.Severity != c.want || !has(a.Reasons, c.why) || v.Overall != c.want {
			t.Errorf("ago %v: severity %s overall %s reasons %v, want %s with %s", c.ago, a.Severity, v.Overall, a.Reasons, c.want, c.why)
		}
	}
}

func TestOnlyFirstClassEscalates(t *testing.T) {
	v := engine.Evaluate(snap(watchdog(), alert("NodeExporterDown", "host-d", time.Hour)), testPolicy(nil), now)
	a := find(t, v, "NodeExporterDown")
	if a.Severity != model.Yellow || v.Overall != model.Yellow {
		t.Fatalf("non-first-class host escalated: %+v", a)
	}
}

// An announced dark holds before expires_at and has expired at expires_at.
func TestAnnouncedDarkExpiryEdge(t *testing.T) {
	p := testPolicy(nil)
	p.Holds[1].ExpiresAt = now.Add(time.Nanosecond)
	v := engine.Evaluate(snap(watchdog(), alert("CustomJob", "host-e", time.Hour)), p, now)
	if a := find(t, v, "CustomJob"); !a.Expected || !has(a.Reasons, model.ReasonHeldAnnouncedDark) || v.Overall != model.Green {
		t.Fatalf("before expiry: %+v overall %s", a, v.Overall)
	}
	p.Holds[1].ExpiresAt = now
	v = engine.Evaluate(snap(watchdog(), alert("CustomJob", "host-e", time.Hour)), p, now)
	if a := find(t, v, "CustomJob"); a.Expected || !has(a.Reasons, model.ReasonAnnouncedDarkExpired) || v.Overall != model.Yellow {
		t.Fatalf("at expiry: %+v overall %s", a, v.Overall)
	}
}

// Unmapped hosts never escalate under first_class, but do under "all".
func TestEscalationHostScope(t *testing.T) {
	p := testPolicy(nil)
	v := engine.Evaluate(snap(watchdog(), alert("NodeExporterDown", "Not A Slug", time.Hour)), p, now)
	if a := find(t, v, "NodeExporterDown"); a.Severity != model.Yellow || a.Host != model.Unmapped || !has(a.Reasons, model.ReasonUnmappedHost) {
		t.Fatalf("first_class: %+v", a)
	}
	p.Rules[1].Escalate.Hosts = model.HostsAll
	v = engine.Evaluate(snap(watchdog(), alert("NodeExporterDown", "Not A Slug", time.Hour)), p, now)
	if a := find(t, v, "NodeExporterDown"); a.Severity != model.Red {
		t.Fatalf("all: %+v", a)
	}
}

// With replicas declared, the table of SPEC section 5.
func TestReplicasRule(t *testing.T) {
	p := testPolicy([]string{"r1", "r2"})
	ne := func(ago time.Duration, replica string) model.Alert {
		return alert("NodeExporterDown", "host-a", ago, "replica", replica)
	}
	peer := func(replica string) model.Alert {
		return alert("PeerPrometheusDown", "host-b", time.Hour, "replica", replica)
	}
	cases := []struct {
		name     string
		alerts   []model.Alert
		sev      model.Severity
		reason   model.Reason
		replicas []string
	}{
		{"both report past hold", []model.Alert{ne(time.Hour, "r1"), ne(30*time.Minute, "r2")}, model.Red, model.ReasonNodeExporterBothViews, []string{"r1", "r2"}},
		{"both report, merged age within hold", []model.Alert{ne(time.Hour, "r1"), ne(5*time.Minute, "r2")}, model.Yellow, model.ReasonNodeExporterWithinHold, []string{"r1", "r2"}},
		{"one report, other live and silent", []model.Alert{ne(time.Hour, "r1")}, model.Yellow, model.ReasonNodeExporterViewsSplit, []string{"r1"}},
		{"one report, other lost", []model.Alert{ne(time.Hour, "r1"), peer("r2")}, model.Red, model.ReasonNodeExporterSingleView, []string{"r1"}},
		{"lost peer, merged age still within hold", []model.Alert{ne(5*time.Minute, "r1"), peer("r2")}, model.Yellow, model.ReasonNodeExporterWithinHold, []string{"r1"}},
		{"the reporter itself is lost", []model.Alert{ne(time.Hour, "r1"), peer("r1")}, model.Yellow, model.ReasonNodeExporterViewsSplit, []string{"r1"}},
		{"unlabeled report cannot be attributed", []model.Alert{alert("NodeExporterDown", "host-a", time.Hour)}, model.Red, model.ReasonNodeExporterSingleView, []string{}},
		{"unlabeled report, inside the hold", []model.Alert{alert("NodeExporterDown", "host-a", 5*time.Minute)}, model.Yellow, model.ReasonNodeExporterWithinHold, []string{}},
		{"unlabeled report, exactly at the hold", []model.Alert{alert("NodeExporterDown", "host-a", 10*time.Minute)}, model.Red, model.ReasonNodeExporterSingleView, []string{}},
		{"undeclared replica cannot be attributed", []model.Alert{ne(time.Hour, "r9")}, model.Red, model.ReasonNodeExporterSingleView, []string{"r9"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := engine.Evaluate(snap(append([]model.Alert{watchdog()}, c.alerts...)...), p, now)
			a := find(t, v, "NodeExporterDown")
			if a.Severity != c.sev || !has(a.Reasons, c.reason) {
				t.Fatalf("severity %s reasons %v, want %s with %s", a.Severity, a.Reasons, c.sev, c.reason)
			}
			if len(a.Replicas) != len(c.replicas) {
				t.Fatalf("replicas %v, want %v", a.Replicas, c.replicas)
			}
		})
	}
}

// replicas unset: replica labels are listed but ignored for agreement.
func TestReplicasUnsetIsOneView(t *testing.T) {
	v := engine.Evaluate(snap(watchdog(),
		alert("NodeExporterDown", "host-a", time.Hour, "replica", "r1")), testPolicy(nil), now)
	a := find(t, v, "NodeExporterDown")
	if a.Severity != model.Red || !has(a.Reasons, model.ReasonNodeExporterSingleView) || len(a.Replicas) != 1 {
		t.Fatalf("%+v", a)
	}
}

// With replicas unset an unlabeled report is the one view, past the hold or not.
func TestUnlabeledReportReplicasUnset(t *testing.T) {
	p := testPolicy(nil)
	v := engine.Evaluate(snap(watchdog(), alert("NodeExporterDown", "host-a", time.Hour)), p, now)
	if a := find(t, v, "NodeExporterDown"); a.Severity != model.Red || !has(a.Reasons, model.ReasonNodeExporterSingleView) {
		t.Fatalf("past the hold: %+v", a)
	}
	v = engine.Evaluate(snap(watchdog(), alert("NodeExporterDown", "host-a", 5*time.Minute)), p, now)
	if a := find(t, v, "NodeExporterDown"); a.Severity != model.Yellow || !has(a.Reasons, model.ReasonNodeExporterWithinHold) {
		t.Fatalf("inside the hold: %+v", a)
	}
}

func TestSourceStateFloorsYellow(t *testing.T) {
	for _, st := range []model.SourceState{model.SourceUnreachable, model.SourceStale} {
		s := snap(watchdog())
		s.State = st
		v := engine.Evaluate(s, testPolicy(nil), now)
		want := model.ReasonAlertmanagerUnreachable
		if st == model.SourceStale {
			want = model.ReasonAlertmanagerStale
		}
		if v.Overall != model.Yellow || !has(v.Reasons, want) || has(v.Reasons, model.ReasonWatchdogOnly) {
			t.Errorf("%s: overall %s reasons %v", st, v.Overall, v.Reasons)
		}
	}
}

func TestEmptySnapshotIsYellowWatchdogMissing(t *testing.T) {
	v := engine.Evaluate(snap(), testPolicy(nil), now)
	if v.Overall != model.Yellow || !has(v.Reasons, model.ReasonWatchdogMissing) || v.Watchdog.Seen || v.Watchdog.LastSeen != nil {
		t.Fatalf("%+v", v)
	}
	if v.Alerts == nil || v.Reasons == nil || v.Sources == nil {
		t.Fatal("slices must not be nil")
	}
}

// A held alert is excused even when its rule says RED, and shows YELLOW.
func TestHeldAlertNeverReadsRed(t *testing.T) {
	v := engine.Evaluate(snap(watchdog(), alert("DiskSpaceCritical", "host-a", time.Hour, "port", "6443")), testPolicy(nil), now)
	a := find(t, v, "DiskSpaceCritical")
	if !a.Expected || a.Severity == model.Red || v.Overall != model.Green {
		t.Fatalf("%+v overall %s", a, v.Overall)
	}
}

// The engine bounds what it echoes even if the decoder did not.
func TestEngineBoundsOutputStrings(t *testing.T) {
	bad := "BAD\x00\n label"
	a := alert("X", "host-a", time.Minute)
	a.Name = bad
	a.SourceSeverity = &bad
	a.Labels["replica"] = bad
	v := engine.Evaluate(snap(watchdog(), a), testPolicy(nil), now)
	got := find(t, v, model.Unnamed)
	if got.SourceSeverity != nil || len(got.Replicas) != 1 || got.Replicas[0] != model.Unmapped {
		t.Fatalf("%+v", got)
	}
	re := regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	if !re.MatchString(got.Host) {
		t.Fatalf("host %q", got.Host)
	}
}

// Two targets on one (name, host) are two alerts, not one merged entry.
func TestTargetsDoNotCollapse(t *testing.T) {
	p := testPolicy(nil)
	p.TargetLabels = []string{"mountpoint"}
	v := engine.Evaluate(snap(watchdog(),
		alert("DiskSpaceCritical", "host-a", time.Hour, "mountpoint", "/Volumes/Media"),
		alert("DiskSpaceCritical", "host-a", time.Hour, "mountpoint", "/Volumes/Image"),
	), p, now)
	var got []model.VerdictAlert
	for _, a := range v.Alerts {
		if a.Name == "DiskSpaceCritical" {
			got = append(got, a)
		}
	}
	if len(got) != 2 {
		t.Fatalf("got %d DiskSpaceCritical alerts, want two: %+v", len(got), got)
	}
	if got[0].Target != "/Volumes/Image" || got[1].Target != "/Volumes/Media" {
		t.Fatalf("targets %q/%q, want /Volumes/Image then /Volumes/Media", got[0].Target, got[1].Target)
	}
	if got[0].Host != "host-a" || got[1].Host != "host-a" {
		t.Fatalf("hosts %q/%q", got[0].Host, got[1].Host)
	}
}

// The target is the first configured label with a non-empty value. A value
// that fails hygiene becomes the literal unmapped; no value omits the target.
func TestTargetSelection(t *testing.T) {
	p := testPolicy(nil)
	p.TargetLabels = []string{"mountpoint", "device"}
	cases := []struct {
		name  string
		extra []string
		want  string
	}{
		{"first label wins", []string{"mountpoint", "/Volumes/Image", "device", "/dev/disk1"}, "/Volumes/Image"},
		{"first label empty", []string{"mountpoint", "", "device", "/dev/disk1"}, "/dev/disk1"},
		{"first label absent", []string{"device", "/dev/disk1"}, "/dev/disk1"},
		{"unconfigured label is ignored", []string{"mount", "/mnt/data"}, ""},
		{"unsafe value is unmapped", []string{"mountpoint", "a/../b"}, model.Unmapped},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := engine.Evaluate(snap(watchdog(), alert("DiskSpaceCritical", "host-a", time.Hour, c.extra...)), p, now)
			if a := find(t, v, "DiskSpaceCritical"); a.Target != c.want {
				t.Fatalf("target %q, want %q", a.Target, c.want)
			}
		})
	}
	t.Run("unset target_labels reports no target", func(t *testing.T) {
		v := engine.Evaluate(snap(watchdog(),
			alert("DiskSpaceCritical", "host-a", time.Hour, "mountpoint", "/Volumes/Image")), testPolicy(nil), now)
		if a := find(t, v, "DiskSpaceCritical"); a.Target != "" {
			t.Fatalf("target %q, want empty", a.Target)
		}
	})
}

func TestMergeSourceSeverityPicksSmallestAndHeldDoesNotEscalate(t *testing.T) {
	crit, warn := "critical", "warning"
	a1 := alert("DiskSpaceWarning", "host-a", time.Hour, "replica", "r1")
	a1.SourceSeverity = &warn
	a2 := alert("DiskSpaceWarning", "host-a", time.Hour, "replica", "r2")
	a2.SourceSeverity = &crit
	p := testPolicy([]string{"r1", "r2"})
	v := engine.Evaluate(snap(watchdog(), a1, a2), p, now)
	if got := find(t, v, "DiskSpaceWarning").SourceSeverity; got == nil || *got != crit {
		t.Fatalf("merged source severity = %v, want %q", got, crit)
	}

	p.Holds = []model.Hold{{
		ID:    "known-host",
		Kind:  model.HoldKnown,
		Match: model.Match{"alertname": {Equals: "NodeExporterDown"}},
	}}
	vHeld := engine.Evaluate(snap(watchdog(), alert("NodeExporterDown", "host-a", time.Hour)), p, now)
	got := find(t, vHeld, "NodeExporterDown")
	if !got.Expected || got.Severity != model.Yellow {
		t.Fatalf("held escalating alert = %+v, want expected YELLOW", got)
	}
	if has(got.Reasons, model.ReasonNodeExporterSingleView) || has(got.Reasons, model.ReasonNodeExporterBothViews) {
		t.Fatalf("held alert must not escalate: %v", got.Reasons)
	}
}

func TestEngineMutationContracts(t *testing.T) {
	loc := time.FixedZone("UTC+2", 2*3600)
	lastOK := now.In(loc)
	s := snap(watchdog())
	s.State = ""
	s.LastOK = &lastOK
	v := engine.Evaluate(s, testPolicy(nil), now)
	if v.Sources[0].State != model.SourceUnreachable {
		t.Fatalf("empty source state = %q, want unreachable", v.Sources[0].State)
	}
	if v.Sources[0].LastOK == nil || !v.Sources[0].LastOK.Equal(lastOK) || v.Sources[0].LastOK.Location() != time.UTC {
		t.Fatalf("LastOK = %v, want UTC %v", v.Sources[0].LastOK, lastOK.UTC())
	}

	// Peer loss ignores missing replica, unmapped replica, and silenced peers.
	p := testPolicy([]string{"r1", "r2"})
	node := alert("NodeExporterDown", "host-a", time.Hour, "replica", "r1")
	peerNoRep := alert("PeerPrometheusDown", "host-b", time.Hour)
	peerBadRep := alert("PeerPrometheusDown", "host-c", time.Hour, "replica", "BAD!!")
	peerSil := alert("PeerPrometheusDown", "host-d", time.Hour, "replica", "r2")
	peerSil.State = model.StateSilenced
	vPeer := engine.Evaluate(snap(watchdog(), node, peerNoRep, peerBadRep, peerSil), p, now)
	if got := find(t, vPeer, "NodeExporterDown"); !has(got.Reasons, model.ReasonNodeExporterViewsSplit) {
		t.Fatalf("ignored peers must not mark r2 lost: %+v", got)
	}
	peerInh := alert("DiskSpaceWarning", "host-e", time.Hour)
	peerInh.State = model.StateInhibited
	vInh := engine.Evaluate(snap(watchdog(), peerInh), p, now)
	if got := find(t, vInh, "DiskSpaceWarning"); got.Status != model.StatusSuppressed || !has(got.Reasons, model.ReasonInhibited) {
		t.Fatalf("inhibited alert = %+v", got)
	}

	// Exact age == 0 is not clock skew.
	atNow := alert("DiskSpaceCritical", "host-a", 0)
	vNow := engine.Evaluate(snap(watchdog(), atNow), p, now)
	if got := find(t, vNow, "DiskSpaceCritical"); has(got.Reasons, model.ReasonAlertClockSkew) {
		t.Fatalf("age 0 must not report clock skew: %v", got.Reasons)
	}

	// Multiple matching rules: worse severity wins; tie keeps earliest rule.
	pMulti := testPolicy(nil)
	pMulti.Rules = []model.Rule{
		{ID: "first-yellow", Match: model.Match{"alertname": eq("Multi")}, Severity: model.Yellow},
		{ID: "second-red", Match: model.Match{"alertname": eq("Multi")}, Severity: model.Red},
		{ID: "third-red", Match: model.Match{"alertname": eq("Multi")}, Severity: model.Red},
	}
	vMulti := engine.Evaluate(snap(watchdog(), alert("Multi", "host-a", time.Hour)), pMulti, now)
	if got := find(t, vMulti, "Multi"); got.Severity != model.Red || got.RuleID == nil || *got.RuleID != "second-red" {
		t.Fatalf("multi-rule verdict = %+v, want RED from second-red", got)
	}

	// Tie-break ordering: heartbeat before non-heartbeat, then reasonKey (mapped vs unmapped).
	hb := alert("Same", "unmapped", time.Hour)
	nonHB := alert("Same", "unmapped", time.Hour)
	badHost := alert("Same", "BAD HOST!!", time.Hour)
	pSort := testPolicy(nil)
	pSort.Watchdog.AlertName = ""
	vSort := engine.Evaluate(snap(nonHB, badHost), pSort, now)
	if len(vSort.Alerts) != 2 {
		t.Fatalf("expected 2 distinct mapped/unmapped groups, got %d", len(vSort.Alerts))
	}
	if !has(vSort.Alerts[0].Reasons, model.ReasonUnmappedHost) || has(vSort.Alerts[1].Reasons, model.ReasonUnmappedHost) {
		t.Fatalf("expected mapped alert before unmapped alert: %+v %+v", vSort.Alerts[0], vSort.Alerts[1])
	}
	pHB := testPolicy(nil)
	pHB.Watchdog.AlertName = "Same"
	vHB := engine.Evaluate(snap(hb), pHB, now)
	if !has(vHB.Alerts[0].Reasons, model.ReasonHeartbeat) {
		t.Fatalf("expected heartbeat alert: %+v", vHB.Alerts[0])
	}
}

func TestWatchdogOnlyReasonRequiresGreen(t *testing.T) {
	p := testPolicy(nil)
	ok := engine.Evaluate(snap(watchdog()), p, now)
	if ok.Overall != model.Green || !has(ok.Reasons, model.ReasonWatchdogOnly) {
		t.Fatalf("watchdog-only verdict = %s %v, want GREEN [watchdog_only]", ok.Overall, ok.Reasons)
	}
	busy := engine.Evaluate(snap(watchdog(), alert("DiskSpaceCritical", "host-a", time.Hour)), p, now)
	if busy.Overall == model.Green || has(busy.Reasons, model.ReasonWatchdogOnly) {
		t.Fatalf("non-green verdict = %s %v must not carry watchdog_only", busy.Overall, busy.Reasons)
	}
}
