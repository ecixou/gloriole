package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Workflow is one CI pipeline: a GitHub, Gitea or Forgejo Actions workflow
// file, or a GitLab pipeline (.gitlab-ci.yml with the files it includes).
type Workflow struct {
	File        string   `json:"file"`
	Kind        string   `json:"kind"` // github, gitea, forgejo or gitlab
	Name        string   `json:"name"`
	Files       []string `json:"files,omitempty"` // GitLab: every file the pipeline is built from
	Lines       int      `json:"lines"`
	Triggers    []string `json:"triggers"`
	Inputs      []*Input `json:"inputs,omitempty"`
	Perms       string   `json:"perms,omitempty"`
	PermsSet    bool     `json:"permsSet"`
	Concurrency string   `json:"concurrency,omitempty"`
	Jobs        []*Job   `json:"jobs"`
	InlineLines int      `json:"inlineLines"`
	Programs    int      `json:"programs"`
	Depth       int      `json:"depth"`
	Findings    int      `json:"findings"`
	text        string
	tagOnly     bool // push: only for tags, so it runs after a change is in
	biggest     int  // GitLab: lines of the largest file the pipeline is built from
	biggestFile string
}

type Input struct {
	Name    string   `json:"name"`
	Type    string   `json:"type,omitempty"`
	Options []string `json:"options,omitempty"`
	Line    int      `json:"line"`
}

type Job struct {
	ID          string   `json:"id"`
	Name        string   `json:"name,omitempty"`
	File        string   `json:"file,omitempty"` // set when the job lives in an included file
	Stage       string   `json:"stage,omitempty"`
	Manual      bool     `json:"manual,omitempty"`
	Wait        []string `json:"wait,omitempty"` // GitLab: jobs of the stage before, waited for without needs:
	Line        int      `json:"line"`
	Lines       int      `json:"lines"`
	RunsOn      string   `json:"runsOn,omitempty"`
	Needs       []string `json:"needs,omitempty"`
	If          string   `json:"if,omitempty"`
	Env         string   `json:"environment,omitempty"`
	Perms       string   `json:"perms,omitempty"`
	PermsSet    bool     `json:"permsSet"`
	Uses        string   `json:"uses,omitempty"`
	Timeout     bool     `json:"timeout"`
	Steps       []*Step  `json:"steps"`
	Secrets     []string `json:"secrets,omitempty"`
	Scripts     []string `json:"scripts,omitempty"`
	InlineLines int      `json:"inlineLines"`
	Programs    int      `json:"programs"`
	Level       int      `json:"level"`
	Findings    int      `json:"findings"`
	raw         string
	with        *yaml.Node // inputs handed to a called workflow
}

type Step struct {
	Name     string   `json:"name,omitempty"`
	Line     int      `json:"line"`
	Uses     string   `json:"uses,omitempty"`
	If       string   `json:"if,omitempty"`
	RunLines int      `json:"runLines,omitempty"`
	Programs []string `json:"programs,omitempty"`
	Scripts  []string `json:"scripts,omitempty"`
	COE      bool     `json:"coe,omitempty"`
	run      string
	with     *yaml.Node
	alias    string // GitLab: the job name, which says what its script is for
	src      string // GitLab: file:line where the block is written, shared or not
}

func mget(n *yaml.Node, key string) *yaml.Node {
	return mgetDepth(n, key, 0)
}

// mgetDepth also looks through merge keys (<<: *defaults), which both
// GitHub and GitLab files use to share settings between jobs.
func mgetDepth(n *yaml.Node, key string, depth int) *yaml.Node {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode || depth > 8 {
		return nil
	}
	var merges []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return deref(n.Content[i+1])
		}
		if n.Content[i].Value == "<<" && n.Content[i].Tag == "!!merge" {
			merges = append(merges, deref(n.Content[i+1]))
		}
	}
	for _, m := range merges {
		if m != nil && m.Kind == yaml.SequenceNode {
			for _, c := range m.Content {
				if v := mgetDepth(c, key, depth+1); v != nil {
					return v
				}
			}
		} else if v := mgetDepth(m, key, depth+1); v != nil {
			return v
		}
	}
	return nil
}

// deref follows a YAML alias (*name) to the anchored node (&name).
func deref(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 8; i++ {
		n = n.Alias
	}
	return n
}

func mkey(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i]
		}
	}
	return nil
}

func scalars(n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return []string{n.Value}
	case yaml.SequenceNode:
		var out []string
		for _, c := range n.Content {
			if c.Kind == yaml.ScalarNode {
				out = append(out, c.Value)
			}
		}
		return out
	case yaml.MappingNode:
		var out []string
		for i := 0; i+1 < len(n.Content); i += 2 {
			out = append(out, n.Content[i].Value)
		}
		return out
	}
	return nil
}

func permSummary(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	if n.Kind == yaml.ScalarNode {
		return n.Value
	}
	var parts []string
	for i := 0; i+1 < len(n.Content); i += 2 {
		parts = append(parts, n.Content[i].Value+":"+n.Content[i+1].Value)
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func runsOn(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	if n.Kind == yaml.MappingNode {
		var parts []string
		if g := mget(n, "group"); g != nil {
			parts = append(parts, "group:"+g.Value)
		}
		parts = append(parts, scalars(mget(n, "labels"))...)
		return strings.Join(parts, ",")
	}
	return strings.Join(scalars(n), ",")
}

var (
	reSecret  = regexp.MustCompile(`secrets\.([A-Za-z0-9_]+)`)
	reScript  = regexp.MustCompile(`(?:^|[\s"'=(:])((?:\./)?[\w.\-/]+\.(?:sh|bash|py|js|mjs|cjs|ts|rb|ps1|pl))\b`)
	reHeredoc = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)
	// A script without an extension, called by its path: ./scripts/test.
	reBareScript = regexp.MustCompile(`(?:^|[\s"'=(:])((?:\./)?(?:scripts?|bin|tools|hack|ci)/[\w\-/]+)(?:\s|$|["')])`)
	reInterp     = regexp.MustCompile(`\b(python[0-9.]*|node|ruby|perl|php|deno|bun|pwsh)\b`)
)

func parseWorkflow(file, text string, rp *repo) (*Workflow, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("not a mapping")
	}
	root := doc.Content[0]
	lines := strings.Split(text, "\n")
	w := &Workflow{File: file, Kind: "github", Lines: len(lines), text: text}
	if n := mget(root, "name"); n != nil {
		w.Name = n.Value
	}
	on := mget(root, "on")
	if on == nil {
		on = mget(root, "true") // YAML 1.1 readers turn `on` into true
	}
	w.Triggers = scalars(on)
	if p := mget(on, "push"); p != nil && p.Kind == yaml.MappingNode && mget(p, "tags") != nil && mget(p, "branches") == nil && mget(p, "branches-ignore") == nil {
		w.tagOnly = true
	}
	if wd := mget(on, "workflow_dispatch"); wd != nil {
		if in := mget(wd, "inputs"); in != nil && in.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(in.Content); i += 2 {
				v := in.Content[i+1]
				inp := &Input{Name: in.Content[i].Value, Line: in.Content[i].Line}
				if t := mget(v, "type"); t != nil {
					inp.Type = t.Value
				}
				inp.Options = scalars(mget(v, "options"))
				w.Inputs = append(w.Inputs, inp)
			}
		}
	}
	if p := mget(root, "permissions"); p != nil {
		w.PermsSet = true
		w.Perms = permSummary(p)
	}
	if c := mget(root, "concurrency"); c != nil {
		if c.Kind == yaml.ScalarNode {
			w.Concurrency = c.Value
		} else if g := mget(c, "group"); g != nil {
			w.Concurrency = g.Value
		}
	}
	jobs := mget(root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return w, nil
	}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		k, v := jobs.Content[i], deref(jobs.Content[i+1])
		j := &Job{ID: k.Value, Line: k.Line}
		end := len(lines)
		if i+2 < len(jobs.Content) {
			end = jobs.Content[i+2].Line - 1
		}
		if end < j.Line {
			end = j.Line
		}
		j.Lines = end - j.Line + 1
		j.raw = strings.Join(lines[j.Line-1:min(end, len(lines))], "\n")
		if n := mget(v, "name"); n != nil {
			j.Name = n.Value
		}
		j.RunsOn = runsOn(mget(v, "runs-on"))
		j.Needs = scalars(mget(v, "needs"))
		if n := mget(v, "if"); n != nil {
			j.If = n.Value
		}
		if n := mget(v, "environment"); n != nil {
			if n.Kind == yaml.MappingNode {
				if nm := mget(n, "name"); nm != nil {
					j.Env = nm.Value
				}
			} else {
				j.Env = n.Value
			}
		}
		if p := mget(v, "permissions"); p != nil {
			j.PermsSet = true
			j.Perms = permSummary(p)
		}
		if n := mget(v, "uses"); n != nil {
			j.Uses = n.Value
			j.with = mget(v, "with")
		}
		j.Timeout = mget(v, "timeout-minutes") != nil
		seenSecret := map[string]bool{}
		for _, m := range reSecret.FindAllStringSubmatch(j.raw, -1) {
			if !seenSecret[m[1]] {
				seenSecret[m[1]] = true
				j.Secrets = append(j.Secrets, m[1])
			}
		}
		sort.Strings(j.Secrets)
		seenScript := map[string]bool{}
		if steps := mget(v, "steps"); steps != nil {
			for _, s := range steps.Content {
				s = deref(s)
				st := &Step{Line: s.Line}
				if n := mget(s, "name"); n != nil {
					st.Name = n.Value
				}
				if n := mget(s, "uses"); n != nil {
					st.Uses = n.Value
				}
				if n := mget(s, "if"); n != nil {
					st.If = n.Value
				}
				if n := mget(s, "continue-on-error"); n != nil && n.Value == "true" {
					st.COE = true
				}
				st.with = mget(s, "with")
				if n := mget(s, "run"); n != nil {
					setRun(st, n.Value, rp, j, seenScript)
				}
				j.Steps = append(j.Steps, st)
			}
		}
		w.InlineLines += j.InlineLines
		w.Programs += j.Programs
		w.Jobs = append(w.Jobs, j)
	}
	levels(w)
	return w, nil
}

// setRun records a step's shell: its length, the programs written into it
// and the repository scripts it calls.
func setRun(st *Step, run string, rp *repo, j *Job, seenScript map[string]bool) {
	st.run = run
	st.RunLines = strings.Count(strings.TrimRight(run, "\n"), "\n") + 1
	st.Programs = embeddedPrograms(run)
	ms := reScript.FindAllStringSubmatch(run, -1)
	ms = append(ms, reBareScript.FindAllStringSubmatch(run, -1)...)
	for _, m := range ms {
		p := strings.TrimPrefix(m[1], "./")
		if rp.exists(p) {
			st.Scripts = append(st.Scripts, p)
			if !seenScript[p] {
				seenScript[p] = true
				j.Scripts = append(j.Scripts, p)
			}
		}
	}
	j.InlineLines += st.RunLines
	j.Programs += len(st.Programs)
}

// fileOf is the file a job is written in.
func (w *Workflow) fileOf(j *Job) string {
	if j.File != "" {
		return j.File
	}
	return w.File
}

// embeddedPrograms finds programs in another language written inline with a
// heredoc, such as python - <<'PY' ... PY, and says how long each one is.
func embeddedPrograms(run string) []string {
	lines := strings.Split(run, "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		m := reHeredoc.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		lang := reInterp.FindString(lines[i])
		if lang == "" {
			continue
		}
		lang = strings.TrimRight(lang, "0123456789.")
		n := 0
		for k := i + 1; k < len(lines); k++ {
			if strings.TrimSpace(lines[k]) == m[1] {
				break
			}
			n++
		}
		out = append(out, fmt.Sprintf("%s:%d", lang, n))
		i += n
	}
	return out
}

// levels places each job in a column: one more than the deepest job it needs.
func levels(w *Workflow) {
	byID := map[string]*Job{}
	for _, j := range w.Jobs {
		byID[j.ID] = j
	}
	memo := map[string]int{}
	var depth func(id string, seen map[string]bool) int
	depth = func(id string, seen map[string]bool) int {
		if d, ok := memo[id]; ok {
			return d
		}
		j := byID[id]
		if j == nil || seen[id] {
			return 0
		}
		seen[id] = true
		d := 0
		for _, n := range append(append([]string{}, j.Needs...), j.Wait...) {
			if byID[n] != nil {
				d = max(d, depth(n, seen)+1)
			}
		}
		delete(seen, id)
		memo[id] = d
		return d
	}
	for _, j := range w.Jobs {
		j.Level = depth(j.ID, map[string]bool{})
		w.Depth = max(w.Depth, j.Level+1)
	}
}
