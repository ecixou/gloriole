package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSARIFAndFailOn(t *testing.T) {
	r := &Report{Findings: []*Finding{
		{Sev: "high", Layer: "danger", Rule: "script-injection", Title: "Text from outside is pasted straight into shell", File: ".github/workflows/ci.yml", Line: 12, Job: "a", Fix: "Use env."},
		{Sev: "low", Layer: "slow", Rule: "no-timeout", Title: "3 jobs have no time limit", File: ".github/workflows", Where: []string{".github/workflows/ci.yml#a", ".github/workflows/cd.yml#b"}},
	}}
	out := filepath.Join(t.TempDir(), "x.sarif")
	if err := writeSARIF(out, r); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	var log sarifLog
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	res := log.Runs[0].Results
	if log.Version != "2.1.0" || len(res) != 2 || res[0].Level != "error" || res[0].Locations[0].Physical.Region.StartLine != 12 {
		t.Errorf("unexpected SARIF: %s", b)
	}
	if len(res[1].Locations) != 3 {
		t.Errorf("a finding over two workflows should carry each: %+v", res[1].Locations)
	}
	if failing(r, "high") != 1 || failing(r, "medium") != 1 || failing(r, "low") != 2 {
		t.Errorf("failing counts wrong: %d %d %d", failing(r, "high"), failing(r, "medium"), failing(r, "low"))
	}
}
