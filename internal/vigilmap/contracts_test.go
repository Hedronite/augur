package vigilmap

import (
	"fmt"
	"strings"
	"testing"
)

func TestVigilMapMaxAlertsBoundaryAndHostSort(t *testing.T) {
	mkDoc := func(n int) []byte {
		var b strings.Builder
		b.WriteString(`{"apiVersion":"augur.verdict/v0","generated_at":"2026-01-15T12:00:00Z","time_source":"wall","observed":true,"valid_for":60,"overall":"RED","policy_sha256":"` + strings.Repeat("0", 64) + `","reasons":[],"watchdog":{"seen":true,"last_seen":"2026-01-15T12:00:00Z"},"sources":[{"id":"alertmanager","state":"ok","last_ok":"2026-01-15T12:00:00Z","alert_count":` + fmt.Sprint(n) + `}],"alerts":[`)
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			host := fmt.Sprintf("host-%03d", i)
			if i == 0 && n == 2 {
				host = "host-b"
			} else if i == 1 && n == 2 {
				host = "host-a"
			}
			fmt.Fprintf(&b, `{"name":"DiskFull","host":%q,"severity":"RED","expected":false,"status":"active","starts_at":"2026-01-15T11:00:00Z","replicas":[],"reasons":["rule_matched"]}`, host)
		}
		b.WriteString(`]}`)
		return []byte(b.String())
	}

	bExact, _, err := FromVerdictJSON(mkDoc(MaxAlerts))
	if err != nil || bExact.Omitted != 0 || len(bExact.Alerts) != MaxAlerts {
		t.Fatalf("exact MaxAlerts: omitted=%d len=%d err=%v", bExact.Omitted, len(bExact.Alerts), err)
	}
	bOver, _, err := FromVerdictJSON(mkDoc(MaxAlerts + 1))
	if err != nil || bOver.Omitted != 1 || len(bOver.Alerts) != MaxAlerts {
		t.Fatalf("MaxAlerts+1: omitted=%d len=%d err=%v", bOver.Omitted, len(bOver.Alerts), err)
	}
	bSort, _, err := FromVerdictJSON(mkDoc(2))
	if err != nil || bSort.Alerts[0].Host != "host-a" || bSort.Alerts[1].Host != "host-b" {
		t.Fatalf("host sort failed: %+v err=%v", bSort.Alerts, err)
	}
	emptySrc := []byte(`{"apiVersion":"augur.verdict/v0","generated_at":"2026-01-15T12:00:00Z","time_source":"wall","observed":false,"valid_for":60,"overall":"YELLOW","policy_sha256":"` + strings.Repeat("0", 64) + `","reasons":[],"watchdog":{"seen":false},"sources":[],"alerts":[]}`)
	bEmpty, _, err := FromVerdictJSON(emptySrc)
	if err != nil || bEmpty.AlertmanagerLastOK != nil {
		t.Fatalf("empty sources: lastOK=%v err=%v", bEmpty.AlertmanagerLastOK, err)
	}
}
