package model_test

import (
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Hedronite/augur/internal/model"
)

// TestReasonsMatchVerdictSchema keeps the Go enum and verdict.v0.json equal.
func TestReasonsMatchVerdictSchema(t *testing.T) {
	raw, err := os.ReadFile("../../schema/verdict.v0.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Defs struct {
			Reason struct {
				Enum []string `json:"enum"`
			} `json:"reason"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	want := doc.Defs.Reason.Enum
	sort.Strings(want)

	var got []string
	for _, r := range model.AllReasons() {
		got = append(got, string(r))
	}
	if len(got) != len(want) {
		t.Fatalf("reason count: go %d, schema %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("reason %d: go %q, schema %q", i, got[i], want[i])
		}
	}
}

func TestSeverityRank(t *testing.T) {
	if model.Worse(model.Green, model.Yellow) != model.Yellow ||
		model.Worse(model.Red, model.Yellow) != model.Red ||
		model.Worse(model.Yellow, model.Yellow) != model.Yellow {
		t.Fatal("Worse is wrong")
	}
	if model.Severity("bogus").Rank() <= model.Red.Rank() {
		t.Fatal("an unknown severity must rank above RED")
	}
}

func TestResolveSlug(t *testing.T) {
	for in, ok := range map[string]bool{"host-a": true, "r1": true, "": false, "Host": false, "a b": false} {
		got, matched := model.ResolveSlug(in)
		if matched != ok {
			t.Errorf("ResolveSlug(%q) matched=%v, want %v", in, matched, ok)
		}
		if !ok && got != model.Unmapped {
			t.Errorf("ResolveSlug(%q) = %q, want %q", in, got, model.Unmapped)
		}
	}
}

// TestResolveTarget locks the hygiene rule: a target that is not publishable is
// replaced by the literal unmapped, never echoed. The address, tailnet, mDNS and
// home-path samples are assembled at run time so the repository's own scrub does
// not carry them.
func TestResolveTarget(t *testing.T) {
	ipv4 := "10." + "20.30.40"
	tailnet := "node" + ".ts" + ".net"
	mdns := "printer" + ".loc" + "al"
	cases := map[string]bool{
		"/Volumes/Image":               true,
		"/":                            true,
		"disk 1":                       true,
		"Volumes/Scratch Disk":         true,
		"unmapped":                     true,
		"a..b":                         true,
		"/Volumes/Image/":              true,
		"999." + "999.999.999":         true, // not an address: the pattern allows it
		"":                             false,
		strings.Repeat("a", 64):        true,
		strings.Repeat("a", 65):        false,
		" Volume":                      false,
		"Volume ":                      false,
		"Vol  ume":                     false,
		"a/../b":                       false,
		"..":                           false,
		ipv4:                           false,
		"vol/" + ipv4:                  false,
		"10.0.0." + "254":              false,
		"10.0.0." + "255":              false,
		"999." + "999.999.999 " + ipv4: false, // first quad out of range, second a real address
		tailnet:                        false,
		"VOL/SCAN" + ".TS" + ".NET":    false,
		mdns:                           false,
		"LPR" + ".LOC" + "AL":          false,
		"/Us" + "ers/" + "someone":     false,
		"/US" + "ERS/" + "someone":     false,
		"/ho" + "me/" + "someone":      false,
		"/HO" + "ME/" + "someone":      false,
		"/srv/data":                    true,
		"a\tb":                         false,
		"caf\u00e9":                    false,
		"port:443":                     false,
		"10.0.0." + "256":              true, // out of range, not an address literal
	}
	for in, ok := range cases {
		got, matched := model.ResolveTarget(in)
		if matched != ok {
			t.Errorf("ResolveTarget(%q) matched=%v, want %v", in, matched, ok)
		}
		if matched && got != in {
			t.Errorf("ResolveTarget(%q) = %q, want the value unchanged", in, got)
		}
		if !matched && got != model.Unmapped {
			t.Errorf("ResolveTarget(%q) = %q, want %q", in, got, model.Unmapped)
		}
	}
}

// Vigil's contract (Hedronite/vigil 3b0926d, schema/vigil.summary.v0.schema.json
// and docs/semantics.md section 4). The schema is vendored under
// testdata/vigil/vendor; these are copies from that commit, and the tests below
// fail if our side drifts from them.
const (
	vigilReasonPattern = `^[a-z][a-z0-9_]{0,47}$`
	vigilSlugPattern   = `^[a-z][a-z0-9\-]{0,31}$`
)

var vigilOwnReasons = []string{"source_stale", "source_unavailable", "schema_major", "clock_skew", "authority_unavailable", "declaration_drift"}

// No Augur code may equal one of Vigil's own: Vigil concatenates its own codes
// and an authority's into one flat verdicts[].reasons, so a shared string would
// be ambiguous.
func TestNoReasonCollidesWithVigil(t *testing.T) {
	for _, r := range model.AllReasons() {
		for _, v := range vigilOwnReasons {
			if string(r) == v {
				t.Errorf("reason %q is one of Vigil's own codes", r)
			}
		}
	}
}

// Every code must pass Vigil's shape check, or Vigil would drop the verdict.
func TestEveryReasonFitsVigilsPattern(t *testing.T) {
	re := regexp.MustCompile(vigilReasonPattern)
	for _, r := range model.AllReasons() {
		if !re.MatchString(string(r)) {
			t.Errorf("reason %q does not match Vigil's reason pattern %s", r, vigilReasonPattern)
		}
	}
}

// Our slug is Vigil's with one allowance: it may start with a digit, where
// Vigil's starts with a letter. Hosts and replicas travel in augur{}, which
// Vigil's schema does not hold to its slug, so no verdict is refused for it.
// Either side moving fails here.
func TestSlugAgainstVigilsSlug(t *testing.T) {
	vigil := regexp.MustCompile(vigilSlugPattern)
	for in, ok := range map[string]bool{
		"-host": false, "host-": true, "host--a": true, "-": false, "a": true, "9host": true, "0": true,
		strings.Repeat("a", 32): true, strings.Repeat("a", 33): false,
	} {
		if _, matched := model.ResolveSlug(in); matched != ok {
			t.Errorf("ResolveSlug(%q) matched=%v, want %v", in, matched, ok)
		}
		leadingDigit := in != "" && in[0] >= '0' && in[0] <= '9'
		if got, want := vigil.MatchString(in), ok && !leadingDigit; got != want {
			t.Errorf("Vigil slug match for %q = %v, want %v", in, got, want)
		}
	}
}

func TestSeverityRankWorseAndEmptyMatch(t *testing.T) {
	if model.Green.Rank() != 0 || model.Yellow.Rank() != 1 || model.Red.Rank() != 2 || model.Severity("BOGUS").Rank() != 3 {
		t.Fatal("unexpected severity rank ordering")
	}
	if got := model.Worse(model.Yellow, model.Yellow); got != model.Yellow {
		t.Fatalf("Worse(Y,Y) = %q", got)
	}
	if got := model.Worse(model.Green, model.Red); got != model.Red {
		t.Fatalf("Worse(G,R) = %q", got)
	}
	if got := model.Worse(model.Red, model.Yellow); got != model.Red {
		t.Fatalf("Worse(R,Y) = %q", got)
	}
	if got := model.Worse(model.Severity("FOO"), model.Severity("BAR")); got != model.Severity("FOO") {
		t.Fatalf("Worse(FOO,BAR) = %q, want FOO", got)
	}
	if !(model.Matcher{Equals: "A"}).Matches("A") || (model.Matcher{Equals: "A"}).Matches("B") {
		t.Fatal("equality Matcher mismatch")
	}
	rx := regexp.MustCompile("^A$")
	if !(model.Matcher{Regex: rx}).Matches("A") || (model.Matcher{Regex: rx}).Matches("AB") {
		t.Fatal("regex Matcher mismatch")
	}
	if (model.Match{}).Matches(map[string]string{"alertname": "A"}) {
		t.Fatal("empty Match must not match")
	}
	m := model.Match{"alertname": {Equals: "A"}}
	if m.Matches(map[string]string{"host": "h"}) || m.Matches(map[string]string{"alertname": "B"}) || !m.Matches(map[string]string{"alertname": "A"}) {
		t.Fatal("Match.Matches contract failed")
	}
}
