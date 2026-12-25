package engine

import (
	"testing"
	"time"

	"github.com/Hedronite/augur/internal/model"
)

func TestLostReplicasSkipsMissingUnmappedAndSuppressed(t *testing.T) {
	ms := []member{
		{alert: model.Alert{Labels: map[string]string{"alertname": peerDown}, State: model.StateActive}},
		{alert: model.Alert{Labels: map[string]string{"alertname": peerDown}, State: model.StateActive}, hasReplica: true, replica: model.Unmapped},
		{alert: model.Alert{Labels: map[string]string{"alertname": peerDown}, State: model.StateSilenced}, hasReplica: true, replica: "r2"},
	}
	if lost := lostReplicas(ms); len(lost) != 0 {
		t.Fatalf("expected no lost replicas, got %v", lost)
	}
	ms = append(ms, member{
		alert:      model.Alert{Labels: map[string]string{"alertname": peerAbsent}, State: model.StateActive},
		hasReplica: true,
		replica:    "r1",
	})
	if lost := lostReplicas(ms); len(lost) != 1 || !lost["r1"] {
		t.Fatalf("expected only r1 lost, got %v", lost)
	}
}

func TestSortAlertsHeartbeatBeforeNonHeartbeat(t *testing.T) {
	ts := time.Date(2026, 1, 15, 11, 0, 0, 0, time.UTC)
	nonHB := model.VerdictAlert{Name: "Watchdog", Host: "unmapped", StartsAt: ts, Reasons: []model.Reason{model.ReasonUnmatchedDefault}}
	hb := model.VerdictAlert{Name: "Watchdog", Host: "unmapped", StartsAt: ts, Reasons: []model.Reason{model.ReasonHeartbeat}}
	as := []model.VerdictAlert{nonHB, hb}
	sortAlerts(as)
	if !isHeartbeat(as[0]) || isHeartbeat(as[1]) {
		t.Fatalf("expected heartbeat alert first, got %+v", as)
	}
}
