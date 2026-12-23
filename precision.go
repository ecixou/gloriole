package main

// "gloriole precision LABELS" measures the checks against findings a person
// has read and labelled: public repositories pinned to a commit, each
// finding marked tp (right) or fp (wrong). It reports, per rule, how many
// of the right ones are still found and how many of the wrong ones are
// still reported, so a change to a check shows what it costs.
//
// LABELS is a tab-separated file:
//
//	# repository   commit   rule   match   tp|fp   note
//	https://github.com/o/r   9f2c...   docker-sock   docker-compose.yml   tp   app mounts the socket
//
// match is text that must appear in the finding: its file, a place it
// names, its title or its detail.

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type label struct {
	Repo, Commit, Rule, Match, Label, Note string
	Line                                   int
}

func readLabels(file string) ([]label, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []label
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		c := strings.Split(sc.Text(), "\t")
		if len(c) < 5 || (c[4] != "tp" && c[4] != "fp") {
			return nil, fmt.Errorf("%s:%d: want repository, commit, rule, match, tp|fp and a note, separated by tabs", file, n)
		}
		lb := label{Repo: c[0], Commit: c[1], Rule: c[2], Match: c[3], Label: c[4], Line: n}
		if len(c) > 5 {
			lb.Note = c[5]
		}
		out = append(out, lb)
	}
	return out, sc.Err()
}

// matches tells whether a finding is the one a label is about.
func (lb label) matches(f *Finding) bool {
	if f.Rule != lb.Rule {
		return false
	}
	at := f.File
	if f.Line > 0 {
		at = fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	for _, s := range append([]string{at, f.Title, f.Detail}, f.Where...) {
		if strings.Contains(s, lb.Match) {
			return true
		}
	}
	return false
}

// checkout gives a folder with the repository at the commit: from -local,
// where clones are named owner_name, or fetched into the work folder.
func checkout(ctx context.Context, repo, commit, local, work string) (string, error) {
	name := repoName(repo)
	if local != "" {
		dir := filepath.Join(local, strings.Replace(name, "/", "_", 1))
		if _, err := os.Stat(dir); err == nil {
			if h := gitHead(dir); h != "" && !strings.HasPrefix(h, commit) {
				return "", fmt.Errorf("%s is at %.12s, the labels are for %.12s", dir, h, commit)
			}
			return dir, nil
		}
	}
	dir := filepath.Join(work, strings.Replace(name, "/", "_", 1)+"@"+commit[:min(12, len(commit))])
	if gitHead(dir) != "" {
		return dir, nil
	}
	os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	for _, args := range [][]string{
		{"init", "-q", dir},
		{"-C", dir, "fetch", "-q", "--depth", "1", "--", repo, commit},
		{"-C", dir, "checkout", "-q", "FETCH_HEAD"},
	} {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("git %s: %s", args[len(args)-2], strings.TrimSpace(string(out)))
		}
	}
	return dir, nil
}

func precisionMain(args []string) {
	fs := flag.NewFlagSet("gloriole precision", flag.ExitOnError)
	local := fs.String("local", "", "a folder of clones named owner_name, used before fetching")
	work := fs.String("work", filepath.Join(os.TempDir(), "gloriole-precision"), "where fetched repositories are kept")
	verbose := fs.Bool("v", false, "list every label that no longer holds")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: gloriole precision LABELS.tsv [-local DIR] [-work DIR] [-v]")
		fs.PrintDefaults()
	}
	if len(args) == 0 {
		fs.Usage()
		os.Exit(1)
	}
	file := args[0]
	fs.Parse(args[1:])
	labels, err := readLabels(file)
	if err == nil && len(labels) == 0 {
		err = errors.New("no labels in " + file)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gloriole:", err)
		os.Exit(1)
	}
	type tally struct{ tp, tpFound, fp, fpFound int }
	byRule := map[string]*tally{}
	var lost []string
	reports := map[string]*Report{}
	for _, lb := range labels {
		key := lb.Repo + "@" + lb.Commit
		r, ok := reports[key]
		if !ok {
			dir, err := checkout(context.Background(), lb.Repo, lb.Commit, *local, *work)
			if err == nil {
				r, err = Scan(dir)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "gloriole: %s: %v\n", lb.Repo, err)
			}
			reports[key] = r
		}
		if r == nil {
			continue
		}
		found := false
		for _, f := range r.Findings {
			if lb.matches(f) {
				found = true
				break
			}
		}
		t := byRule[lb.Rule]
		if t == nil {
			t = &tally{}
			byRule[lb.Rule] = t
		}
		switch {
		case lb.Label == "tp":
			t.tp++
			if found {
				t.tpFound++
			} else {
				lost = append(lost, fmt.Sprintf("  missed  %s:%d %s %s %s", file, lb.Line, lb.Rule, repoName(lb.Repo), lb.Match))
			}
		case found:
			t.fp++
			t.fpFound++
			lost = append(lost, fmt.Sprintf("  wrong   %s:%d %s %s %s", file, lb.Line, lb.Rule, repoName(lb.Repo), lb.Match))
		default:
			t.fp++
		}
	}
	var rules []string
	for r := range byRule {
		rules = append(rules, r)
	}
	sort.Strings(rules)
	pct := func(a, b int) string {
		if b == 0 {
			return "    -"
		}
		return fmt.Sprintf("%4.0f%%", 100*float64(a)/float64(b))
	}
	fmt.Printf("%-24s %9s %9s %9s %9s\n", "rule", "right", "found", "wrong", "precision")
	var all tally
	for _, r := range rules {
		t := byRule[r]
		all.tp += t.tp
		all.tpFound += t.tpFound
		all.fp += t.fp
		all.fpFound += t.fpFound
		fmt.Printf("%-24s %9d %9s %9s %9s\n", r, t.tp, pct(t.tpFound, t.tp), fmt.Sprintf("%d/%d", t.fpFound, t.fp), pct(t.tpFound, t.tpFound+t.fpFound))
	}
	fmt.Printf("%-24s %9d %9s %9s %9s\n", "all", all.tp, pct(all.tpFound, all.tp), fmt.Sprintf("%d/%d", all.fpFound, all.fp), pct(all.tpFound, all.tpFound+all.fpFound))
	fmt.Printf("\nright: labelled correct; found: share of those still reported; wrong: labelled wrong and still reported / all labelled wrong.\n")
	if *verbose && len(lost) > 0 {
		fmt.Println()
		fmt.Println(strings.Join(lost, "\n"))
	}
}
