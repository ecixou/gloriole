package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHistoryMarksNewAndFixed(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(t.TempDir(), "h.json")
	write(t, root, ".github/workflows/release.yml", delWorkflow)
	write(t, root, "deploy/app.Dockerfile", delApp)
	write(t, root, "compose.prod.yml", delCompose)
	scan := func() *Report {
		r, err := Scan(root)
		if err != nil {
			t.Fatal(err)
		}
		if err := applyHistory(r, file, "c1"); err != nil {
			t.Fatal(err)
		}
		return r
	}
	newOnes := func(r *Report) (n int) {
		for _, f := range r.Findings {
			if f.New {
				n++
			}
		}
		return
	}

	r := scan()
	if len(r.History) != 1 || r.Since != "" || newOnes(r) != 0 {
		t.Fatalf("first scan: history %d, since %q, new %d", len(r.History), r.Since, newOnes(r))
	}
	ids := map[string]bool{}
	for _, f := range r.Findings {
		if f.ID == "" || ids[f.ID] {
			t.Fatalf("finding %q has an empty or repeated id %q", f.Title, f.ID)
		}
		ids[f.ID] = true
	}

	// Remove the Compose file, add a root image: some fixed, one new.
	os.Remove(filepath.Join(root, "compose.prod.yml"))
	write(t, root, "deploy/gone.Dockerfile", "FROM alpine:3.20\nRUN echo hi\n")
	r = scan()
	if len(r.History) != 2 || r.Since == "" {
		t.Fatalf("second scan: history %d, since %q", len(r.History), r.Since)
	}
	fixed := map[string]bool{}
	for _, it := range r.Fixed {
		fixed[it.Rule] = true
	}
	if !fixed["privileged"] || !fixed["docker-sock"] || !fixed["secret-in-compose"] {
		t.Errorf("fixed = %v", r.Fixed)
	}
	if newOnes(r) == 0 {
		t.Error("the gone.Dockerfile root image is new")
	}
	for _, f := range r.Findings {
		if f.New && f.Rule == "runs-as-root" {
			t.Error("one more root image is the same finding with a new count, not a new one")
		}
	}
	for _, f := range r.Findings {
		if f.New && f.Rule == "secret-in-image" {
			t.Error("a finding that was there before is not new")
		}
	}

	// The same result again is not kept twice, and still compares with the scan before.
	r = scan()
	if len(r.History) != 2 || len(r.Fixed) == 0 {
		t.Errorf("repeat scan: history %d, fixed %d", len(r.History), len(r.Fixed))
	}
}

func TestRemoteKeys(t *testing.T) {
	want := "github.com/ecixou/gloriole"
	for _, u := range []string{
		"git@github.com:ecixou/gloriole.git",
		"ssh://git@github.com/ecixou/gloriole",
		"https://github.com/ecixou/gloriole.git",
		"https://user:token@GitHub.com/ecixou/gloriole/",
	} {
		if got := normalRemote(u); got != want {
			t.Errorf("normalRemote(%q) = %q", u, got)
		}
	}
}
