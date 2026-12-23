package main

import (
	"path/filepath"
	"testing"
)

func TestPrecisionLabels(t *testing.T) {
	// The shipped set must stay readable.
	ls, err := readLabels(filepath.Join("testdata", "precision.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ls) < 100 {
		t.Errorf("only %d labels", len(ls))
	}
	for _, lb := range ls {
		if len(lb.Commit) != 40 {
			t.Errorf("line %d: %q is not a full commit", lb.Line, lb.Commit)
		}
	}
	f := &Finding{Rule: "prt-checkout", File: ".github/workflows/x.yml", Line: 66, Title: "t", Detail: "d"}
	for match, want := range map[string]bool{".github/workflows/x.yml:66": true, ".github/workflows/x.yml": true, ":67": false} {
		if got := (label{Rule: "prt-checkout", Match: match}).matches(f); got != want {
			t.Errorf("match %q = %v", match, got)
		}
	}
	if (label{Rule: "other", Match: "x.yml"}).matches(f) {
		t.Error("a label for another rule matched")
	}
}
