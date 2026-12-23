package main

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// GitLab CI: .gitlab-ci.yml and the local files it includes are read as
// one pipeline, the way GitLab builds it. Stages give the columns of the
// map; needs: draws the edges, and a job without needs: waits for the
// whole stage before it.

// Top-level keys that are settings, not jobs.
var glReserved = map[string]bool{"stages": true, "variables": true, "default": true, "include": true, "workflow": true,
	"image": true, "services": true, "cache": true, "before_script": true, "after_script": true, "types": true, "spec": true}

// Keys a job takes from default: when it has none of its own.
var glDefaults = map[string]bool{"image": true, "before_script": true, "after_script": true, "tags": true, "timeout": true,
	"services": true, "cache": true, "interruptible": true, "retry": true, "artifacts": true, "hooks": true, "id_tokens": true}

// The old form: these could stand at the top level instead of under default:.
var glLegacyTop = map[string]bool{"image": true, "services": true, "cache": true, "before_script": true, "after_script": true}

var (
	// Variables a job reads that carry credentials. GitLab has no secrets
	// context: a masked variable looks like any other, so the name decides.
	reGLSecret     = regexp.MustCompile(`\$\{?([A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIALS?|KUBECONFIG|KUBE_CONFIG)[A-Z0-9_]*)\}?`)
	glBuiltinCreds = map[string]bool{"CI_JOB_TOKEN": true, "CI_REGISTRY_PASSWORD": true, "CI_DEPLOY_PASSWORD": true, "CI_DEPENDENCY_PROXY_PASSWORD": true}
	reGLSource     = regexp.MustCompile(`CI_PIPELINE_SOURCE\s*==\s*["']?([a-z_]+)`)
)

type glDoc struct {
	file string
	text string
	root *yaml.Node // the file's documents merged into one mapping
	spec *yaml.Node // the spec: header, when the file has one
	keys []*yaml.Node
}

type glExternal struct {
	kind, what, ref string
	file            string
	line            int
}

// readGLDoc reads every YAML document in a file: a file with a spec:
// header has the header first and the configuration after ---.
func readGLDoc(file, text string) (*glDoc, error) {
	d := &glDoc{file: file, text: text, root: &yaml.Node{Kind: yaml.MappingNode}}
	dec := yaml.NewDecoder(strings.NewReader(text))
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(n.Content) == 0 {
			continue
		}
		m := n.Content[0]
		if m.Kind == yaml.ScalarNode && m.Value == "" {
			continue
		}
		if m.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("not a mapping")
		}
		if len(m.Content) == 2 && m.Content[0].Value == "spec" {
			d.spec = deref(m.Content[1])
			continue
		}
		d.root.Content = append(d.root.Content, m.Content...)
	}
	for i := 0; i+1 < len(d.root.Content); i += 2 {
		d.keys = append(d.keys, d.root.Content[i])
	}
	return d, nil
}

// glFlat flattens a scalar or a list, also lists nested through anchors,
// into its strings.
func glFlat(n *yaml.Node) []string {
	n = deref(n)
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Value == "" {
			return nil
		}
		return []string{n.Value}
	case yaml.SequenceNode:
		var out []string
		for _, c := range n.Content {
			out = append(out, glFlat(c)...)
		}
		return out
	case yaml.MappingNode:
		var out []string
		for i := 0; i+1 < len(n.Content); i += 2 {
			out = append(out, glFlat(n.Content[i+1])...)
		}
		return out
	}
	return nil
}

// glIncludes lists what a file includes: local files as repository paths,
// and parts fetched from elsewhere when the pipeline starts.
func glIncludes(d *glDoc) (local []string, at map[string]int, ext []glExternal) {
	at = map[string]int{}
	inc := mget(d.root, "include")
	if inc == nil {
		return
	}
	items := []*yaml.Node{inc}
	if inc.Kind == yaml.SequenceNode {
		items = inc.Content
	}
	addLocal := func(p string, line int) {
		p = strings.TrimPrefix(strings.TrimSpace(p), "/")
		if p != "" {
			local = append(local, p)
			at[p] = line
		}
	}
	for _, it := range items {
		it = deref(it)
		if it == nil {
			continue
		}
		if it.Kind == yaml.ScalarNode {
			if strings.Contains(it.Value, "://") {
				ext = append(ext, glExternal{kind: "remote", what: it.Value, file: d.file, line: it.Line})
			} else {
				addLocal(it.Value, it.Line)
			}
			continue
		}
		switch {
		case mget(it, "local") != nil:
			addLocal(mget(it, "local").Value, it.Line)
		case mget(it, "remote") != nil:
			ext = append(ext, glExternal{kind: "remote", what: mget(it, "remote").Value, file: d.file, line: it.Line})
		case mget(it, "project") != nil:
			ref := ""
			if r := mget(it, "ref"); r != nil {
				ref = r.Value
			}
			ext = append(ext, glExternal{kind: "project", what: mget(it, "project").Value, ref: ref, file: d.file, line: it.Line})
		case mget(it, "component") != nil:
			c := mget(it, "component").Value
			what, ref, _ := strings.Cut(c, "@")
			ext = append(ext, glExternal{kind: "component", what: what, ref: ref, file: d.file, line: it.Line})
		case mget(it, "template") != nil:
			// GitLab's own templates ship with GitLab itself.
		}
	}
	return
}

// parseGitLab reads the GitLab pipeline, if the repository has one.
func parseGitLab(rp *repo) (*Workflow, []*Finding) {
	const main = ".gitlab-ci.yml"
	if _, ok := rp.text[main]; !ok {
		return nil, nil
	}
	var out []*Finding
	var docs []*glDoc
	var ext []glExternal
	seen := map[string]bool{}
	var texts []string
	var load func(file string, depth int)
	load = func(file string, depth int) {
		if seen[file] || depth > 6 {
			return
		}
		seen[file] = true
		d, err := readGLDoc(file, rp.text[file])
		if err != nil {
			out = append(out, &Finding{Sev: "high", Layer: "hanging", Rule: "workflow-unreadable", Title: "GitLab cannot run this pipeline: the YAML is broken", File: file,
				Detail: err.Error() + ". GitLab rejects the whole pipeline, so no job in it runs, and the project looks checked when it is not.",
				Fix:    "Fix the YAML; the pipeline editor's validator in GitLab shows the exact spot."})
			return
		}
		texts = append(texts, d.text)
		locals, at, e := glIncludes(d)
		ext = append(ext, e...)
		for _, l := range locals {
			if strings.Contains(l, "$") {
				continue // chosen by a variable when the pipeline starts
			}
			if strings.ContainsAny(l, "*?") {
				re := regexp.MustCompile("^" + strings.TrimPrefix(globRE(l).String(), "(^|/)"))
				var hits []string
				for f := range rp.text {
					if re.MatchString(f) {
						hits = append(hits, f)
					}
				}
				sort.Strings(hits)
				for _, f := range hits {
					load(f, depth+1)
				}
				continue
			}
			if _, ok := rp.text[l]; ok {
				load(l, depth+1)
			} else if !rp.files[l] {
				out = append(out, &Finding{Sev: "high", Layer: "hanging", Rule: "include-missing", Title: "The pipeline includes a file that does not exist", File: file, Line: at[l],
					Detail: l + " is not in the repository. GitLab refuses to create the pipeline, so nothing runs at all.",
					Fix:    "Restore the file or remove the include."})
			}
		}
		// Included files first: the file that includes them overrides their keys.
		docs = append(docs, d)
	}
	load(main, 0)
	if len(docs) == 0 {
		return nil, out
	}

	defs := map[string]*yaml.Node{}
	keyOf := map[string]*yaml.Node{}
	docOf := map[string]*glDoc{}
	var order []string
	for _, d := range docs {
		for i := 0; i+1 < len(d.root.Content); i += 2 {
			k := d.root.Content[i].Value
			if _, ok := defs[k]; !ok {
				order = append(order, k)
			}
			defs[k], keyOf[k], docOf[k] = d.root.Content[i+1], d.root.Content[i], d
		}
	}

	stages := glFlat(defs["stages"])
	if len(stages) == 0 {
		stages = []string{"build", "test", "deploy"}
	}
	stages = append(append([]string{".pre"}, stages...), ".post")
	stageIdx := map[string]int{}
	for i, s := range stages {
		if _, ok := stageIdx[s]; !ok {
			stageIdx[s] = i
		}
	}
	for _, k := range order {
		glResolveRefs(defs[k], defs, 0)
	}
	def := deref(defs["default"])

	// from finds a key on a job, its extends: parents or default:, and
	// says which definition it came from, so a line can be placed in its file.
	var from func(name, key string, depth int) (*yaml.Node, string)
	from = func(name, key string, depth int) (*yaml.Node, string) {
		n := deref(defs[name])
		if v := mget(n, key); v != nil {
			return v, name
		}
		if depth < 10 {
			parents := glFlat(mget(n, "extends"))
			for i := len(parents) - 1; i >= 0; i-- {
				if v, at := from(parents[i], key, depth+1); v != nil {
					return v, at
				}
			}
		}
		return nil, ""
	}
	get := func(name, key string, depth int) *yaml.Node { v, _ := from(name, key, depth); return v }
	jfrom := func(name, key string) (*yaml.Node, string) {
		if v, at := from(name, key, 0); v != nil {
			return v, at
		}
		if glDefaults[key] {
			if v := mget(def, key); v != nil {
				return v, "default"
			}
			if glLegacyTop[key] && defs[key] != nil {
				return deref(defs[key]), key
			}
		}
		return nil, ""
	}
	jget := func(name, key string) *yaml.Node { v, _ := jfrom(name, key); return v }

	w := &Workflow{File: main, Kind: "gitlab", Name: "GitLab pipeline", PermsSet: true, text: strings.Join(texts, "\n")}
	for _, d := range docs {
		n := strings.Count(d.text, "\n") + 1
		w.Lines += n
		if n > w.biggest {
			w.biggest, w.biggestFile = n, d.file
		}
	}
	w.Files = append(w.Files, main)
	for _, d := range docs {
		if d.file != main {
			w.Files = append(w.Files, d.file)
		}
	}

	stageOf := map[string]int{}
	explicit := map[string]bool{}
	for _, name := range order {
		if glReserved[name] || strings.HasPrefix(name, ".") {
			continue
		}
		n := deref(defs[name])
		if n == nil || n.Kind != yaml.MappingNode {
			continue
		}
		if get(name, "script", 0) == nil && get(name, "trigger", 0) == nil && get(name, "run", 0) == nil {
			continue
		}
		d, k := docOf[name], keyOf[name]
		j := &Job{ID: name, Line: k.Line}
		if d.file != main {
			j.File = d.file
		}
		lines := strings.Split(d.text, "\n")
		end := len(lines)
		for i, kk := range d.keys {
			if kk == k && i+1 < len(d.keys) {
				end = d.keys[i+1].Line - 1
			}
		}
		end = max(min(end, len(lines)), j.Line)
		j.Lines = end - j.Line + 1
		j.raw = strings.Join(lines[j.Line-1:end], "\n")

		j.Stage = "test"
		if v := jget(name, "stage"); v != nil && v.Value != "" {
			j.Stage = v.Value
		}
		idx, ok := stageIdx[j.Stage]
		if !ok {
			idx = len(stages)
		}
		stageOf[name] = idx
		j.RunsOn = strings.Join(glFlat(jget(name, "tags")), ",")
		if v := get(name, "needs", 0); v != nil {
			explicit[name] = true
			for _, c := range v.Content {
				c = deref(c)
				if c.Kind == yaml.ScalarNode {
					j.Needs = append(j.Needs, c.Value)
				} else if jb := mget(c, "job"); jb != nil && mget(c, "pipeline") == nil && mget(c, "project") == nil {
					j.Needs = append(j.Needs, jb.Value)
				}
			}
		}
		var conds []string
		if v := jget(name, "when"); v != nil && v.Value == "manual" {
			j.Manual = true
		}
		if r := jget(name, "rules"); r != nil && r.Kind == yaml.SequenceNode {
			for _, c := range r.Content {
				if v := mget(c, "if"); v != nil {
					conds = append(conds, v.Value)
				}
				if v := mget(c, "when"); v != nil && v.Value == "manual" {
					j.Manual = true
				}
			}
		}
		for _, kw := range []string{"only", "except"} {
			if v := jget(name, kw); v != nil {
				conds = append(conds, kw+": "+strings.Join(glFlat(v), ", "))
			}
		}
		j.If = strings.Join(conds, " | ")
		if v := jget(name, "environment"); v != nil {
			if v.Kind == yaml.MappingNode {
				if nm := mget(v, "name"); nm != nil {
					j.Env = nm.Value
				}
			} else {
				j.Env = v.Value
			}
		}
		if v := jget(name, "trigger"); v != nil {
			switch {
			case v.Kind == yaml.ScalarNode:
				j.Uses = "trigger: " + v.Value
			case mget(v, "project") != nil:
				j.Uses = "trigger: " + mget(v, "project").Value
			default:
				j.Uses = "trigger: child pipeline"
			}
		}
		j.Timeout = jget(name, "timeout") != nil
		seenScript := map[string]bool{}
		for _, part := range []string{"before_script", "script", "after_script"} {
			v, at := jfrom(name, part)
			body := glFlat(v)
			if len(body) == 0 {
				continue
			}
			st := &Step{Name: part, Line: v.Line}
			if d := docOf[at]; d != nil {
				// Where the block is written: shared through extends:, default:,
				// an anchor or !reference, it is one block, not copies.
				st.src = fmt.Sprintf("%s:%d", d.file, v.Line)
			}
			if part == "script" {
				st.alias = name // checks judge the script by its job's name
				if af := jget(name, "allow_failure"); af != nil && af.Kind == yaml.ScalarNode && af.Value == "true" {
					st.COE = true
				}
			}
			setRun(st, strings.Join(body, "\n"), rp, j, seenScript)
			j.Steps = append(j.Steps, st)
		}
		src := j.raw
		for _, s := range j.Steps {
			src += "\n" + s.run
		}
		seenSec := map[string]bool{}
		for _, m := range reGLSecret.FindAllStringSubmatch(src, -1) {
			v := m[1]
			if strings.HasPrefix(v, "CI_") && !glBuiltinCreds[v] {
				continue
			}
			if !seenSec[v] {
				seenSec[v] = true
				j.Secrets = append(j.Secrets, v)
			}
		}
		sort.Strings(j.Secrets)
		w.InlineLines += j.InlineLines
		w.Programs += j.Programs
		w.Jobs = append(w.Jobs, j)
	}
	sort.SliceStable(w.Jobs, func(a, b int) bool { return stageOf[w.Jobs[a].ID] < stageOf[w.Jobs[b].ID] })
	// A job without needs: starts when the nearest earlier stage with jobs is done.
	byStage := map[int][]string{}
	for _, j := range w.Jobs {
		byStage[stageOf[j.ID]] = append(byStage[stageOf[j.ID]], j.ID)
	}
	for _, j := range w.Jobs {
		if explicit[j.ID] {
			continue
		}
		for s := stageOf[j.ID] - 1; s >= 0; s-- {
			if len(byStage[s]) > 0 {
				j.Wait = byStage[s]
				break
			}
		}
	}

	// What starts a pipeline: GitLab says it in rules, not in an on: block.
	trig := map[string]bool{"push": true}
	for _, m := range reGLSource.FindAllStringSubmatch(w.text, -1) {
		trig[strings.TrimSuffix(m[1], "_event")] = true
	}
	if strings.Contains(w.text, "CI_MERGE_REQUEST_") || strings.Contains(w.text, "merge_requests") {
		trig["merge_request"] = true
	}
	if strings.Contains(w.text, "CI_COMMIT_TAG") {
		trig["tag"] = true
	}
	for t := range trig {
		w.Triggers = append(w.Triggers, t)
	}
	sort.Strings(w.Triggers)

	// Inputs: spec: inputs: in the header, and pipeline variables that offer choices.
	if ins := mget(docs[len(docs)-1].spec, "inputs"); ins != nil && ins.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(ins.Content); i += 2 {
			in := &Input{Name: ins.Content[i].Value, Line: ins.Content[i].Line, Options: glFlat(mget(ins.Content[i+1], "options"))}
			if t := mget(ins.Content[i+1], "type"); t != nil {
				in.Type = t.Value
			}
			w.Inputs = append(w.Inputs, in)
		}
	}
	if vars := deref(defs["variables"]); vars != nil && vars.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(vars.Content); i += 2 {
			if opts := glFlat(mget(vars.Content[i+1], "options")); len(opts) > 0 {
				w.Inputs = append(w.Inputs, &Input{Name: vars.Content[i].Value, Line: vars.Content[i].Line, Options: opts})
			}
		}
	}

	// Parts fetched from outside when the pipeline starts.
	var moving []string
	where := map[string]bool{}
	for _, e := range ext {
		s := ""
		switch e.kind {
		case "remote":
			s = e.what + " (fetched as it is at run time)"
		case "project":
			if !reGLPinned.MatchString(e.ref) && !glFirstParty(e.what) {
				s = e.what + "@" + nz(e.ref, "default branch")
			}
		case "component":
			if !reGLPinned.MatchString(e.ref) && !glFirstParty(e.what) {
				s = e.what + "@" + nz(e.ref, "latest")
			}
		}
		if s != "" {
			moving = append(moving, s)
			where[e.file] = true
		}
	}
	if len(moving) > 0 {
		var ws []string
		for f := range where {
			ws = append(ws, f)
		}
		sort.Strings(ws)
		out = append(out, &Finding{Sev: "medium", Layer: "danger", Rule: "unpinned-include", Title: fmt.Sprintf("%d %s from outside the repository %s not pinned", len(moving), plural(len(moving), "include", "includes"), plural(len(moving), "is", "are")),
			File: ws[0], Where: ws, Detail: list(moving, 6) + ". Whoever controls that branch, tag or URL decides what your jobs run, with their variables and tokens.",
			Fix: "Pin projects and components to a full commit SHA, and copy remote files into the repository."})
	}
	levels(w)
	return w, out
}

// A commit, written in full or shortened as GitLab shows it.
var reGLPinned = regexp.MustCompile(`^[0-9a-f]{7,40}$`)

// glFirstParty: GitLab's own components (gitlab-org, and the official components/ catalog group), like actions/* on GitHub.
func glFirstParty(what string) bool {
	for _, p := range []string{"$CI_SERVER_FQDN/", "${CI_SERVER_FQDN}/", "$CI_SERVER_HOST/", "${CI_SERVER_HOST}/", "gitlab.com/"} {
		what = strings.TrimPrefix(what, p)
	}
	return strings.HasPrefix(what, "gitlab-org/") || strings.HasPrefix(what, "components/")
}

// glResolveRefs replaces each !reference [.job, key] with what it points
// to, the way GitLab does before it runs anything.
func glResolveRefs(n *yaml.Node, defs map[string]*yaml.Node, depth int) {
	if n == nil || depth > 40 || n.Kind == yaml.AliasNode {
		return
	}
	if n.Kind == yaml.SequenceNode && n.Tag == "!reference" {
		var path []string
		for _, c := range n.Content {
			path = append(path, c.Value)
		}
		if len(path) == 0 {
			return
		}
		t := deref(defs[path[0]])
		for _, k := range path[1:] {
			t = mget(t, k)
		}
		if t != nil && t != n {
			glResolveRefs(t, defs, depth+1)
			*n = *t
		}
		return
	}
	for _, c := range n.Content {
		glResolveRefs(c, defs, depth+1)
	}
}

// glPassedOn reports whether a GitLab pipeline hands an input or variable
// on as it is ($[[ inputs.x ]] or $X in a command) rather than only
// comparing it in rules.
func glPassedOn(text, name string) bool {
	q := regexp.QuoteMeta(name)
	re := regexp.MustCompile(`\$\[\[\s*inputs\.` + q + `\s*(\|[^\]]*)?\]\]|\$\{?` + q + `\b`)
	for _, ln := range strings.Split(text, "\n") {
		if re.MatchString(ln) && !strings.Contains(ln, "==") && !strings.Contains(ln, "!=") && !strings.Contains(ln, "=~") {
			return true
		}
	}
	return false
}
