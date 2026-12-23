package main

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Report is everything one scan learns about a repository.
type Report struct {
	Tool      string      `json:"tool"`
	Version   string      `json:"version"`
	Repo      string      `json:"repo"`
	Generated string      `json:"generated"`
	Files     int         `json:"files"`
	Workflows []*Workflow `json:"workflows"`
	Actions   []*Action   `json:"actions"`
	Rules     []*RuleFile `json:"rules"`
	Guards    []*Guard    `json:"guards"`
	Delivery  []*Delivery `json:"delivery"`
	Findings  []*Finding  `json:"findings"`
	Totals    Totals      `json:"totals"`
	// From the scan history, when there is one.
	History []*Snap    `json:"history,omitempty"`
	Fixed   []SnapItem `json:"fixed,omitempty"` // findings of the last different scan that are gone
	Since   string     `json:"since,omitempty"` // when that scan ran
}

type Totals struct {
	WorkflowLines   int `json:"workflowLines"`
	InlineLines     int `json:"inlineLines"`
	Programs        int `json:"programs"`
	Jobs            int `json:"jobs"`
	RuleFiles       int `json:"ruleFiles"`
	Imperatives     int `json:"imperatives"`
	AutoImperatives int `json:"autoImperatives"`
	MissingRefs     int `json:"missingRefs"`
	Guards          int `json:"guards"`
	GuardsEnforced  int `json:"guardsEnforced"`
	High            int `json:"high"`
	Medium          int `json:"medium"`
	Low             int `json:"low"`
}

// Finding is one place where the layers disagree or something is risky.
// Layer is danger, slow, hanging or tangle.
type Finding struct {
	ID    string `json:"id"` // fingerprint, the same in SARIF and in the history
	New   bool   `json:"new,omitempty"`
	Sev   string `json:"sev"`
	Layer string `json:"layer"`
	Rule  string `json:"rule"`
	Title string `json:"title"`
	File  string `json:"file"`
	Line  int    `json:"line,omitempty"`
	Job   string `json:"job,omitempty"`
	// Where lists the places a finding spans, as "file#job" or "file",
	// so the map can light every job it is about, not only one.
	Where  []string `json:"where,omitempty"`
	Detail string   `json:"detail,omitempty"`
	Fix    string   `json:"fix,omitempty"`
}

// Action is a local composite action under .github/actions.
type Action struct {
	Dir   string `json:"dir"`
	Lines int    `json:"lines"`
	Used  bool   `json:"used"`
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
	".venv": true, "venv": true, "__pycache__": true, ".next": true, "target": true,
	".terraform": true, ".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true,
	".turbo": true, "coverage": true, ".cache": true,
}

var textExt = map[string]bool{
	".md": true, ".mdc": true, ".yml": true, ".yaml": true, ".json": true, ".toml": true,
	".py": true, ".go": true, ".ts": true, ".tsx": true, ".js": true, ".mjs": true, ".cjs": true,
	".sh": true, ".bash": true, ".tf": true, ".hcl": true, ".j2": true, ".cfg": true, ".ini": true,
	".txt": true, ".sql": true, ".html": true, ".css": true, ".tpl": true, ".conf": true,
	".rs": true, ".rb": true, ".ps1": true, ".pl": true, ".mk": true, ".jinja": true, ".env": true,
	".example": true, ".dockerfile": true, ".dhall": true, ".jsonnet": true, ".libsonnet": true, ".star": true, ".bzl": true, ".groovy": true, ".cue": true,
}

// repo is what the walk collects: every file path, and the text of the
// text files so that references can be counted without reading twice.
type repo struct {
	root      string
	files     map[string]bool // slash paths relative to root
	dirs      map[string]bool
	base      map[string]int      // file base name -> how many files carry it
	dirBase   map[string]bool     // folder base names
	byBase    map[string][]string // base name -> every file and folder path with it
	text      map[string]string
	ignore    []*regexp.Regexp
	tokens    map[string]int // word -> occurrences across all text files
	sorted    []string       // every file and folder path, sorted, built on first glob
	globCache map[string]bool
}

func walk(root string) (*repo, error) {
	r := &repo{root: root, files: map[string]bool{}, dirs: map[string]bool{}, base: map[string]int{},
		dirBase: map[string]bool{}, byBase: map[string][]string{}, text: map[string]string{}, globCache: map[string]bool{}}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			if rel != "." {
				r.dirs[rel] = true
				r.dirBase[d.Name()] = true
				r.byBase[d.Name()] = append(r.byBase[d.Name()], rel)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		r.files[rel] = true
		r.base[d.Name()]++
		r.byBase[d.Name()] = append(r.byBase[d.Name()], rel)
		ext := strings.ToLower(path.Ext(d.Name()))
		if textExt[ext] || isNamedText(d.Name()) || ext == "" && reScriptDir.MatchString(rel) {
			if info, e := d.Info(); e == nil && info.Size() <= 1<<20 {
				if b, e := os.ReadFile(p); e == nil {
					s := string(b)
					if ext == "" && strings.ContainsRune(s[:min(len(s), 512)], 0) {
						return nil // a program, not a script
					}
					r.text[rel] = s
				}
			}
		}
		return nil
	})
	r.ignore = readGitignore(filepath.Join(root, ".gitignore"))
	r.tokens = map[string]int{}
	for _, s := range r.text {
		for t, n := range tokenCounts(s) {
			r.tokens[t] += n
		}
	}
	return r, err
}

// tokenCounts splits text into words made of letters, digits, '.', '_'
// and '-', so that deploy.sh, staging-argo-inspect and scripts each count
// as one word. Slashes split, so scripts/deploy.sh gives scripts and deploy.sh.
func tokenCounts(s string) map[string]int {
	m := map[string]int{}
	start := -1
	for i := 0; i <= len(s); i++ {
		word := i < len(s) && (s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z' || s[i] >= '0' && s[i] <= '9' || s[i] == '.' || s[i] == '_' || s[i] == '-')
		if word && start < 0 {
			start = i
		} else if !word && start >= 0 {
			t := strings.Trim(s[start:i], ".-")
			if t != "" {
				m[t]++
			}
			start = -1
		}
	}
	return m
}

// mentionedOutside reports whether any text file other than self contains s.
func (r *repo) mentionedOutside(s, self string) bool {
	for f, t := range r.text {
		if f != self && strings.Contains(t, s) {
			return true
		}
	}
	return false
}

// readGitignore turns the root .gitignore into patterns. Negations are left
// out: the result only says "this path is expected to be absent from git".
func readGitignore(file string) []*regexp.Regexp {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	var out []*regexp.Regexp
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "!") {
			continue
		}
		anchored := strings.HasPrefix(ln, "/") || strings.Contains(strings.TrimSuffix(ln, "/"), "/")
		ln = strings.Trim(ln, "/")
		re := globRE(ln)
		if anchored {
			re = regexp.MustCompile("^" + strings.TrimPrefix(re.String(), "(^|/)"))
		}
		out = append(out, re)
	}
	return out
}

// ignored reports whether a path, or one of the folders it sits in, is in
// .gitignore: generated or downloaded files a document may rightly mention.
func (r *repo) ignored(p string) bool {
	p = strings.Trim(strings.TrimPrefix(p, "./"), "/")
	parts := strings.Split(p, "/")
	for i := 1; i <= len(parts); i++ {
		sub := strings.Join(parts[:i], "/")
		for _, re := range r.ignore {
			if re.MatchString(sub) {
				return true
			}
		}
	}
	return false
}

// Folders whose files without an extension are usually shell scripts:
// ./scripts/test, bin/lint, hack/verify.
var reScriptDir = regexp.MustCompile(`(^|/)(scripts?|bin|tools|hack|ci)/[^/.]+$`)

func isNamedText(name string) bool {
	switch name {
	case "Makefile", "Dockerfile", "Justfile", "Taskfile", ".cursorrules", ".windsurfrules", "Jenkinsfile", ".gitlab-ci.yml":
		return true
	}
	return strings.HasPrefix(name, "Dockerfile")
}

// exists reports whether a repo-relative path names a file or directory.
func (r *repo) exists(p string) bool {
	p = strings.TrimSuffix(strings.TrimPrefix(p, "./"), "/")
	return p != "" && (r.files[p] || r.dirs[p])
}

// Scan reads a repository and builds its report.
func Scan(dir string) (*Report, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		return nil, &os.PathError{Op: "scan", Path: dir, Err: os.ErrNotExist}
	}
	rp, err := walk(abs)
	if err != nil {
		return nil, err
	}
	rep := &Report{Tool: "gloriole", Version: version, Repo: filepath.Base(abs), Generated: time.Now().Format(time.RFC3339), Files: len(rp.files)}

	var wfFiles []string
	for f := range rp.text {
		if wfKind(f) != "" {
			wfFiles = append(wfFiles, f)
		}
	}
	sort.Strings(wfFiles)
	for _, f := range wfFiles {
		w, err := parseWorkflow(f, rp.text[f], rp)
		if err != nil {
			rep.Findings = append(rep.Findings, &Finding{Sev: "high", Layer: "hanging", Rule: "workflow-unreadable", Title: forgeName[wfKind(f)] + " cannot run this workflow: the YAML is broken", File: f,
				Detail: err.Error() + ". Every check in it silently never runs, and the repository looks protected when it is not. A common cause is a heredoc inside run: | that starts at column 0.",
				Fix:    "Indent the embedded text with the block, or better, move it into a script file."})
			continue
		}
		w.Kind = wfKind(f)
		rep.Workflows = append(rep.Workflows, w)
	}
	gl, glFindings := parseGitLab(rp)
	if gl != nil {
		rep.Workflows = append(rep.Workflows, gl)
	}
	rep.Findings = append(rep.Findings, glFindings...)
	rep.Actions = localActions(rp)
	rep.Rules = readRules(rp)

	rep.Findings = append(rep.Findings, checkWorkflows(rep, rp)...)
	rep.Findings = append(rep.Findings, checkRules(rep, rp)...)
	rep.Findings = append(rep.Findings, checkCode(rep, rp)...)
	var dfs []*Finding
	rep.Delivery, dfs = readDelivery(rep, rp)
	rep.Findings = append(rep.Findings, dfs...)
	rep.Guards = findGuards(rep, rp)
	rep.Findings = append(rep.Findings, checkGuards(rep)...)

	rep.Findings = rollUp(rep.Findings)
	assignIDs(rep.Findings) // before the titles turn singular: an id must not change with a count
	for _, f := range rep.Findings {
		f.Title = singular(f.Title)
	}

	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if rank[a.Sev] != rank[b.Sev] {
			return rank[a.Sev] < rank[b.Sev]
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	t := &rep.Totals
	for _, w := range rep.Workflows {
		t.WorkflowLines += w.Lines
		t.InlineLines += w.InlineLines
		t.Programs += w.Programs
		t.Jobs += len(w.Jobs)
	}
	for _, rf := range rep.Rules {
		t.RuleFiles++
		t.Imperatives += rf.Imperatives
		if rf.Auto {
			t.AutoImperatives += rf.Imperatives
		}
		t.MissingRefs += len(rf.Missing)
	}
	for _, g := range rep.Guards {
		t.Guards++
		if g.Status == "enforced" {
			t.GuardsEnforced++
		}
	}
	byFile := map[string]*Workflow{}
	for _, w := range rep.Workflows {
		byFile[w.File] = w
	}
	for _, f := range rep.Findings {
		switch f.Sev {
		case "high":
			t.High++
		case "medium":
			t.Medium++
		default:
			t.Low++
		}
		if w := byFile[f.File]; w != nil {
			w.Findings++
			for _, j := range w.Jobs {
				if j.ID == f.Job {
					j.Findings++
				}
			}
		}
	}
	return rep, nil
}

// Actions workflows live in one folder per forge, with the same syntax.
var wfDirs = map[string]string{".github/workflows/": "github", ".gitea/workflows/": "gitea", ".forgejo/workflows/": "forgejo"}

var forgeName = map[string]string{"github": "GitHub", "gitea": "Gitea", "forgejo": "Forgejo", "gitlab": "GitLab"}

// wfKind says which forge runs a file as a workflow, or "" for none.
func wfKind(f string) string {
	if !strings.HasSuffix(f, ".yml") && !strings.HasSuffix(f, ".yaml") {
		return ""
	}
	for d, k := range wfDirs {
		if strings.HasPrefix(f, d) && !strings.Contains(strings.TrimPrefix(f, d), "/") {
			return k
		}
	}
	return ""
}

// hygiene rules are small habits. One finding per workflow buries the
// map in identical cards, so from three workflows on they become one.
var hygiene = map[string]string{
	"no-cache":            "%d workflows install dependencies without a cache",
	"no-cancel":           "%d pull request workflows do not cancel outdated runs",
	"no-timeout":          "%d workflows have jobs with no time limit",
	"default-permissions": "%d workflows leave token permissions at the repository default",
	"full-clone":          "%d workflows clone full history in several jobs",
	"copied-shell":        "%d shell blocks are copied between steps and workflows",
	"inputs-in-shell":     "%d workflows paste manual inputs straight into shell",
	"secrets-inherit":     "%d calls hand every secret to another workflow",
}

// Titles are written for many; a count of one reads "1 program", not
// "1 programs", and the verb follows: "1 document points". "11 programs"
// and "21 paths" are left alone.
var (
	singulars = map[string]string{
		"checks are": "check is", "documents point": "document points", "scripts are": "script is",
		"jobs have": "job has", "jobs run": "job runs", "jobs wait": "job waits",
		"third-party actions run": "third-party action runs", "calls hand": "call hands",
		"workflows install": "workflow installs", "workflows have": "workflow has", "workflows leave": "workflow leaves",
		"workflows clone": "workflow clones", "workflows paste": "workflow pastes", "pull request workflows do": "pull request workflow does",
		"shell blocks are": "shell block is", "agent files": "agent file", "paths that do not exist": "path that does not exist", "of the same rules": "rule",
		"programs": "program", "paths": "path", "choices": "choice", "lines": "line", "workflows": "workflow",
		"secrets are written": "secret is written", "secret values are written": "secret value is written", "secrets are passed": "secret is passed",
		"containers run": "container runs", "containers get": "container gets", "containers share": "container shares",
		"images run": "image runs", "images are taken": "image is taken", "images copy": "image copies", "places": "place",
		"jobs": "job", "files": "file", "rules": "rule", "inputs": "input", "modes": "mode", "times": "time",
	}
	reSingular = func() *regexp.Regexp {
		var ks []string
		for k := range singulars {
			ks = append(ks, regexp.QuoteMeta(k))
		}
		// Longer phrases first, so "jobs have" wins over "jobs".
		sort.Slice(ks, func(i, j int) bool { return len(ks[i]) > len(ks[j]) })
		return regexp.MustCompile(`(^|[^0-9])1 (` + strings.Join(ks, "|") + `)\b`)
	}()
)

func singular(t string) string {
	return reSingular.ReplaceAllStringFunc(t, func(m string) string {
		sub := reSingular.FindStringSubmatch(m)
		return sub[1] + "1 " + singulars[sub[2]]
	})
}

func rollUp(fs []*Finding) []*Finding {
	byRule := map[string][]*Finding{}
	for _, f := range fs {
		if hygiene[f.Rule] != "" {
			byRule[f.Rule] = append(byRule[f.Rule], f)
		}
	}
	var out []*Finding
	for _, f := range fs {
		g := byRule[f.Rule]
		if hygiene[f.Rule] == "" || len(g) < 3 {
			out = append(out, f)
			continue
		}
		if g[0] != f {
			continue // folded into the first one
		}
		var files, where []string
		seen := map[string]bool{}
		for _, x := range g {
			if b := path.Base(x.File); !seen[b] {
				seen[b] = true
				files = append(files, b)
			}
			switch {
			case len(x.Where) > 0:
				where = append(where, x.Where...)
			case x.Job != "":
				where = append(where, x.File+"#"+x.Job)
			default:
				where = append(where, x.File)
			}
		}
		out = append(out, &Finding{Sev: f.Sev, Layer: f.Layer, Rule: f.Rule, Title: fmt.Sprintf(hygiene[f.Rule], len(g)), File: path.Dir(f.File),
			Detail: list(files, 10) + ".", Fix: f.Fix, Where: where})
	}
	return out
}

func localActions(rp *repo) []*Action {
	var out []*Action
	for f, s := range rp.text {
		if !strings.HasPrefix(f, ".github/actions/") {
			continue
		}
		b := path.Base(f)
		if b != "action.yml" && b != "action.yaml" {
			continue
		}
		dir := path.Dir(f)
		// Used when any workflow names it, also from a second checkout such
		// as ./tools/.github/actions/x: count mentions outside the action itself.
		used := rp.mentionedOutside(dir, f)
		out = append(out, &Action{Dir: dir, Lines: strings.Count(s, "\n") + 1, Used: used})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	return out
}
