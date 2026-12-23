package main

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// RuleFile is a Markdown or rules file written for people or AI agents.
// Auto is true for files that coding agents load on their own (AGENTS.md,
// CLAUDE.md, Cursor rules and the like): every line there is a standing order.
type RuleFile struct {
	File        string   `json:"file"`
	Auto        bool     `json:"auto"`
	History     bool     `json:"history,omitempty"` // changelog, archive, log or plan: paths not checked
	Lines       int      `json:"lines"`
	Imperatives int      `json:"imperatives"`
	Refs        int      `json:"refs"`
	Missing     []string `json:"missing,omitempty"`
	Elsewhere   []string `json:"elsewhere,omitempty"`
	Blocks      []string `json:"blocks,omitempty"`
	missLine    map[string]int
	orders      []order
}

type order struct {
	text string
	line int
}

var (
	reTick     = regexp.MustCompile("`([^`\n]{2,200})`")
	reLink     = regexp.MustCompile(`\]\(([^)\s#]+)(?:#[^)]*)?\)`)
	reImper    = regexp.MustCompile(`(?i)\b(must|never|do not|don't|always|should not|shouldn't|mustn't|required to|only ever|forbidden|не\s+\S+те|никогда|всегда|обязательно|запрещ)`)
	reBlock    = regexp.MustCompile(`<!--\s*BEGIN\s+([^>]+?)\s*-->`)
	refExt     = regexp.MustCompile(`\.(md|mdc|ya?ml|json|toml|py|go|tsx?|m?js|cjs|sh|bash|tf|hcl|j2|cfg|ini|txt|sql|html|css|tpl|conf|rs|rb|ps1|lock|env|example|jinja|mk)$`)
	namedFiles = map[string]bool{"Makefile": true, "Dockerfile": true, "Justfile": true, "Jenkinsfile": true}
)

var orderWords = []string{"must", "never", "do not", "don't", "always", "should", "required", "only ever", "forbidden", "не ", "никогда", "всегда", "обязательно", "запрещ"}

// mayOrder is a cheap filter in front of reImper: most lines contain none
// of the words, and a substring test is far cheaper than the regexp.
func mayOrder(line string) bool {
	l := strings.ToLower(line)
	for _, w := range orderWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func isAutoRules(f string) bool {
	b := path.Base(f)
	switch b {
	case "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md", "CONVENTIONS.md":
		return !fixture(f)
	}
	if !strings.HasSuffix(b, ".md") && !strings.HasSuffix(b, ".mdc") {
		return false // .claude/ also holds scripts and settings, which are not rules
	}
	if b == "SKILL.md" && !fixture(f) {
		return true // a skill an agent loads when the task calls for it
	}
	for _, d := range []string{".cursor/rules/", ".claude/", ".agents/", ".github/agents/", ".github/instructions/", ".github/prompts/", ".windsurf/rules/", ".clinerules/"} {
		if strings.HasPrefix(f, d) || strings.Contains(f, "/"+d) {
			return !fixture(f)
		}
	}
	return false
}

// fixture is test data: rules files written as examples for a test.
func fixture(f string) bool { return reFixture.MatchString(f) }

var reFixture = regexp.MustCompile(`(^|/)(fixtures?|testdata|__fixtures__|test[-_]?data|snapshots?)/`)

func isRuleFile(f string) bool {
	if fixture(f) {
		return false
	}
	if isAutoRules(f) {
		return true
	}
	return strings.HasSuffix(strings.ToLower(f), ".md") || strings.HasSuffix(f, ".mdc")
}

func readRules(rp *repo) []*RuleFile {
	var out []*RuleFile
	for f, s := range rp.text {
		if !isRuleFile(f) {
			continue
		}
		rf := &RuleFile{File: f, Auto: isAutoRules(f) && !notLive(f), History: notLive(f) || !isAutoRules(f) && historyDoc(f), missLine: map[string]int{}}
		lines := strings.Split(s, "\n")
		rf.Lines = len(lines)
		fence := false
		seen := map[string]bool{}
		for i, ln := range lines {
			t := strings.TrimSpace(ln)
			if strings.HasPrefix(t, "```") {
				fence = !fence
				continue
			}
			if m := reBlock.FindStringSubmatch(t); m != nil {
				rf.Blocks = append(rf.Blocks, m[1])
			}
			if fence {
				continue
			}
			if !rf.History && mayOrder(t) && reImper.MatchString(t) {
				rf.Imperatives++
				rf.orders = append(rf.orders, order{text: t, line: i + 1})
			}
			if rf.History {
				continue // a record of the past or a plan: its paths may be gone or not yet made
			}
			var cands []string
			if reSaysGone.MatchString(ln) {
				continue // "No `lib/x/`: removed", "renamed from `old.go`"
			}
			for _, m := range reTick.FindAllStringSubmatch(ln, -1) {
				cands = append(cands, m[1])
			}
			for _, m := range reLink.FindAllStringSubmatch(ln, -1) {
				cands = append(cands, m[1])
			}
			for _, c := range cands {
				p, ok := pathLike(c)
				if !ok || seen[p] {
					continue
				}
				seen[p] = true
				rf.Refs++
				if resolves(rp, f, p) {
					continue
				}
				if !rp.ignored(p) && gone(rp, f, p) {
					rf.Missing = append(rf.Missing, p)
					rf.missLine[p] = i + 1
				} else {
					rf.Elsewhere = append(rf.Elsewhere, p)
				}
			}
		}
		out = append(out, rf)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Auto != out[j].Auto {
			return out[i].Auto
		}
		return out[i].File < out[j].File
	})
	return out
}

// pathLike decides whether a code span or link target is meant as a file
// path in this repository, and returns it cleaned.
func pathLike(c string) (string, bool) {
	c = strings.TrimSpace(c)
	if c == "" || strings.ContainsAny(c, " \t<>{}$|;,()'\"=@!?") || strings.Contains(c, "://") || strings.HasPrefix(c, "mailto:") {
		return "", false
	}
	if strings.HasPrefix(c, "-") || strings.HasPrefix(c, "~") || strings.HasPrefix(c, "/") || strings.HasPrefix(c, "#") {
		return "", false
	}
	if strings.Contains(c, "...") || placeholder(c) {
		return "", false // an elided path such as gitops/.../vault/, or an example name
	}
	c = strings.TrimSuffix(strings.TrimPrefix(c, "./"), ":")
	b := path.Base(strings.TrimSuffix(c, "/"))
	if namedFiles[b] {
		return c, true
	}
	if !refExt.MatchString(strings.ToLower(c)) {
		// A directory is only taken as one when written with a slash inside
		// and at the end, like `infrastructure/helm/`.
		if strings.HasSuffix(c, "/") && strings.Count(c, "/") >= 1 && len(c) > 2 {
			return c, true
		}
		return "", false
	}
	// Versions such as 1.2.3 and bare extensions such as .yaml are not files.
	if strings.HasPrefix(b, ".") && !strings.Contains(c, "/") && strings.Count(b, ".") == 1 {
		return "", false
	}
	return c, true
}

func resolves(rp *repo, from, p string) bool {
	if strings.ContainsAny(p, "*?[") {
		return rp.globMatches(strings.TrimSuffix(p, "/"))
	}
	clean := strings.TrimSuffix(p, "/")
	if rp.exists(path.Join(path.Dir(from), clean)) || rp.exists(clean) {
		return true
	}
	// A bare name counts when any file or folder anywhere carries it: docs
	// often say `values.yaml` or `aws/` meaning the one being discussed.
	if !strings.Contains(clean, "/") {
		return rp.base[clean] > 0 || rp.dirBase[clean]
	}
	// A path written from some other folder, such as `core/x.py` for
	// projects/a/core/x.py: accept it when some path ends with it.
	for _, p := range rp.byBase[path.Base(clean)] {
		if strings.HasSuffix(p, "/"+clean) {
			return true
		}
	}
	return false
}

var (
	reNotLive     = regexp.MustCompile(`(?i)(^|/)([^/]*backups?[^/]*|[^/]*\.(bak|old)|archived?|templates?)/`)
	reHistory     = regexp.MustCompile(`(?i)(^|/)(archive|archived|history|adr|adrs|decisions|evidence|retro|retros|changes|postmortems?|incidents|journal|logs?)/`)
	reSaysGone    = regexp.MustCompile(`(?i)\b(removed|deleted|no longer|deprecated|formerly|renamed|obsolete)\b`)
	reHistoryBase = regexp.MustCompile(`(?i)^(changelog.*|.*[-_]changelog|changes|history|news|release[-_]?notes?|releases|plan|plans|proposal|tasks|todo|roadmap|backlog|log|.*[-_]log|.*[-_]plan|.*[-_]proposal|\d{4}-\d{2}-\d{2}.*)\.mdx?$`)
	placeholders  = map[string]bool{"name": true, "file": true, "missing": true, "path": true, "foo": true, "bar": true, "baz": true, "xxx": true, "nnnn": true,
		"something": true, "other-skill": true, "your-service": true, "your-app": true, "my-app": true, "my-service": true, "tbd": true, "example-name": true}
	rePlaceholder = regexp.MustCompile(`(?i)[\[\]{}<>]|(^|/)file\d+\.|(^|/)(your|my)[-_]|NNNN|YYYY|XXXX|kebab|\bslug\b|(^|[-_/])example([-_./]|$)|(^|/)[a-z]\.[a-z]+$`)
)

// notLive is a copy kept aside (a backup, an archive) or a template whose
// paths are blanks to fill in: no agent follows its references as orders.
func notLive(f string) bool { return reNotLive.MatchString(f) }

// historyDoc is a changelog, an archive, a log or a plan. Its paths describe
// the past or the future, so a missing one is expected, not a broken rule.
func historyDoc(f string) bool {
	return reHistory.MatchString(f) || reHistoryBase.MatchString(path.Base(f))
}

// placeholder recognises example paths such as ../name/SKILL.md,
// docs/adr/NNNN-title.md or your-service/k8s/ that stand for a real one.
func placeholder(c string) bool {
	if rePlaceholder.MatchString(c) {
		return true
	}
	for _, seg := range strings.Split(strings.Trim(c, "/"), "/") {
		stem := strings.ToLower(strings.TrimSuffix(seg, path.Ext(seg)))
		if placeholders[stem] {
			return true
		}
	}
	return false
}

// gone tells a path that certainly used to be here from one that may live
// somewhere else. It is gone when it is relative (../x), or when its first
// folder exists in this repository but the rest does not. A bare name, a
// runtime file or a path into a sibling repository is not counted as gone.
func gone(rp *repo, from, p string) bool {
	clean := strings.TrimSuffix(p, "/")
	if strings.HasPrefix(clean, "../") {
		return true
	}
	if !strings.Contains(clean, "/") {
		return false
	}
	first, _, _ := strings.Cut(clean, "/")
	return rp.dirs[first] || rp.dirs[path.Join(path.Dir(from), first)]
}

// globMatches reports whether any file or folder matches a glob. Results
// are cached, and only paths under the glob's literal prefix are tried: in
// a repository with 20 000 documents the same few globs recur thousands of times.
func (r *repo) globMatches(g string) bool {
	if v, ok := r.globCache[g]; ok {
		return v
	}
	if r.sorted == nil {
		for f := range r.files {
			r.sorted = append(r.sorted, f)
		}
		for d := range r.dirs {
			r.sorted = append(r.sorted, d)
		}
		sort.Strings(r.sorted)
	}
	re := globRE(g)
	prefix := g[:strings.IndexAny(g, "*?[")]
	hit := false
	try := func(list []string) {
		for _, p := range list {
			if re.MatchString(p) {
				hit = true
				return
			}
		}
	}
	if strings.Contains(prefix, "/") {
		// Anchored at the root or at a folder: only paths that contain the
		// prefix's folder part can match.
		i := sort.SearchStrings(r.sorted, prefix)
		for ; i < len(r.sorted) && strings.HasPrefix(r.sorted[i], prefix) && !hit; i++ {
			try(r.sorted[i : i+1])
		}
		if !hit {
			dirPart := prefix[:strings.LastIndex(prefix, "/")]
			for _, p := range r.byBase[path.Base(dirPart)] {
				if !strings.HasSuffix(p, dirPart) {
					continue
				}
				if !hit {
					try(r.underDir(p))
				}
			}
		}
	} else {
		try(r.sorted)
	}
	r.globCache[g] = hit
	return hit
}

// underDir lists the paths inside a folder, using the sorted path list.
func (r *repo) underDir(dir string) []string {
	i := sort.SearchStrings(r.sorted, dir+"/")
	j := i
	for j < len(r.sorted) && strings.HasPrefix(r.sorted[j], dir+"/") {
		j++
	}
	return r.sorted[i:j]
}

func globRE(g string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(^|/)")
	for i := 0; i < len(g); i++ {
		switch c := g[i]; c {
		case '*':
			if i+1 < len(g) && g[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '[':
			if k := strings.IndexByte(g[i:], ']'); k > 1 {
				b.WriteString(g[i : i+k+1]) // a character class such as [0-5]
				i += k
			} else {
				b.WriteString(`\[`)
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return regexp.MustCompile(`^\b$`)
	}
	return re
}
