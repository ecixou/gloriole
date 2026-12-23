package main

// Scan history: every scan of a repository leaves a small snapshot in the
// user's cache, so the map can show the trend and what is new or fixed
// since the last different result. Nothing leaves the machine.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const historyKeep = 200

// Snap is one scan as the history keeps it.
type Snap struct {
	Time     string     `json:"time"`
	Commit   string     `json:"commit,omitempty"`
	Version  string     `json:"version"`
	High     int        `json:"high"`
	Medium   int        `json:"medium"`
	Low      int        `json:"low"`
	Guards   int        `json:"guards,omitempty"`
	Enforced int        `json:"enforced,omitempty"`
	Items    []SnapItem `json:"items,omitempty"`
}

// SnapItem is a finding as the history keeps it.
type SnapItem struct {
	ID    string `json:"id"`
	Sev   string `json:"sev"`
	Rule  string `json:"rule"`
	Title string `json:"title"`
	File  string `json:"file,omitempty"`
}

type historyFile struct {
	Repo  string  `json:"repo"`
	Snaps []*Snap `json:"snaps"`
}

var reNumbers = regexp.MustCompile(`\d+`)

// assignIDs gives each finding a fingerprint that survives other changes
// in the repository: rule, place and the title with its counts taken out.
// SARIF uses the same one, so code scanning and the history agree.
func assignIDs(fs []*Finding) {
	seen := map[string]int{}
	for _, f := range fs {
		h := sha256.Sum256([]byte(f.Rule + "\x00" + f.File + "\x00" + f.Job + "\x00" + reNumbers.ReplaceAllString(f.Title, "#")))
		id := hex.EncodeToString(h[:8])
		if n := seen[id]; n > 0 {
			seen[id]++
			id += "-" + string(rune('a'+n-1))
		} else {
			seen[id] = 1
		}
		f.ID = id
	}
}

// historyPath is where the history of the repository in dir is kept: one
// file per repository, named after its origin address or, without one, its path.
func historyPath(dir string) (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(repoKey(dir)))
	return filepath.Join(base, "gloriole", "history", hex.EncodeToString(h[:8])+".json"), nil
}

// repoKey names a repository the same way from any clone of it.
func repoKey(dir string) string {
	if u := gitOrigin(dir); u != "" {
		return normalRemote(u)
	}
	abs, _ := filepath.Abs(dir)
	return abs
}

var reUserInfo = regexp.MustCompile(`^([a-z+]+://)[^/@]*@`)

// normalRemote makes git@host:o/r, ssh://git@host/o/r and https://host/o/r.git
// one key, without any credentials an address may carry.
func normalRemote(u string) string {
	u = strings.TrimSpace(u)
	u = reUserInfo.ReplaceAllString(u, "$1")
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	} else if at := strings.Index(u, "@"); at >= 0 && strings.Contains(u[at:], ":") {
		u = strings.Replace(u[at+1:], ":", "/", 1)
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(u, "/"), ".git"))
}

// gitOrigin reads the address of the origin remote from .git/config.
func gitOrigin(dir string) string {
	f, err := os.Open(filepath.Join(dir, ".git", "config"))
	if err != nil {
		return ""
	}
	defer f.Close()
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "[") {
			in = l == `[remote "origin"]`
			continue
		}
		if k, v, ok := strings.Cut(l, "="); in && ok && strings.TrimSpace(k) == "url" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// gitHead returns the commit checked out in dir, if it is a git repository.
func gitHead(dir string) string {
	gd := filepath.Join(dir, ".git")
	b, err := os.ReadFile(filepath.Join(gd, "HEAD"))
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(b))
	ref, ok := strings.CutPrefix(head, "ref: ")
	if !ok {
		return head
	}
	if b, err := os.ReadFile(filepath.Join(gd, filepath.FromSlash(ref))); err == nil {
		return strings.TrimSpace(string(b))
	}
	b, _ = os.ReadFile(filepath.Join(gd, "packed-refs"))
	for _, l := range strings.Split(string(b), "\n") {
		if sha, name, ok := strings.Cut(strings.TrimSpace(l), " "); ok && name == ref {
			return sha
		}
	}
	return ""
}

func snapOf(r *Report, commit string) *Snap {
	s := &Snap{Time: r.Generated, Commit: commit, Version: r.Version, High: r.Totals.High, Medium: r.Totals.Medium, Low: r.Totals.Low,
		Guards: r.Totals.Guards, Enforced: r.Totals.GuardsEnforced}
	for _, f := range r.Findings {
		s.Items = append(s.Items, SnapItem{ID: f.ID, Sev: f.Sev, Rule: f.Rule, Title: f.Title, File: f.File})
	}
	return s
}

func (s *Snap) same(o *Snap) bool {
	if s.Commit != o.Commit || len(s.Items) != len(o.Items) {
		return false
	}
	ids := map[string]bool{}
	for _, it := range s.Items {
		ids[it.ID] = true
	}
	for _, it := range o.Items {
		if !ids[it.ID] {
			return false
		}
	}
	return true
}

// applyHistory compares the report with the last different scan kept in
// file, marks what is new, lists what was fixed, adds the trend and keeps
// this scan. A scan that changes nothing is not kept twice.
func applyHistory(r *Report, file, commit string) error {
	var h historyFile
	b, err := os.ReadFile(file)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &h); err != nil {
			return errors.New("the history file " + file + " is not readable, so it was left as it is: " + err.Error())
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	cur := snapOf(r, commit)
	var base *Snap
	for i := len(h.Snaps) - 1; i >= 0; i-- {
		if !h.Snaps[i].same(cur) {
			base = h.Snaps[i]
			break
		}
	}
	if base != nil {
		was := map[string]bool{}
		for _, it := range base.Items {
			was[it.ID] = true
		}
		now := map[string]bool{}
		for _, f := range r.Findings {
			now[f.ID] = true
			f.New = !was[f.ID]
		}
		for _, it := range base.Items {
			if !now[it.ID] {
				r.Fixed = append(r.Fixed, it)
			}
		}
		sort.SliceStable(r.Fixed, func(i, j int) bool { return sevRank[r.Fixed[i].Sev] < sevRank[r.Fixed[j].Sev] })
		r.Since = base.Time
	}
	if n := len(h.Snaps); n == 0 || !h.Snaps[n-1].same(cur) {
		h.Snaps = append(h.Snaps, cur)
		if len(h.Snaps) > historyKeep {
			h.Snaps = h.Snaps[len(h.Snaps)-historyKeep:]
		}
		h.Repo = r.Repo
		if err := writeAtomic(file, h); err != nil {
			return err
		}
	}
	for _, s := range h.Snaps {
		p := *s
		p.Items = nil
		r.History = append(r.History, &p)
	}
	return nil
}

func writeAtomic(file string, v any) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}
