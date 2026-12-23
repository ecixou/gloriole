package main

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Guards: the orders written for coding agents, set against what CI runs.
// "Run the tests", "never commit secrets", "run `pnpm lint`" are guardrails
// only when a CI job checks them on every change; otherwise they hold for
// as long as an agent remembers them. No AI decides this: topics and
// commands are recognised by pattern, and CI is searched with make targets,
// package scripts, pre-commit hooks and called scripts opened up.

// Guard is one rule from an agent file and what CI does about it.
type Guard struct {
	Topic  string `json:"topic"` // tests, lint, ... or "command"
	Say    string `json:"say"`   // what the rule asks, in a few words
	Cmd    string `json:"cmd,omitempty"`
	Text   string `json:"text"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	More   int    `json:"more,omitempty"` // other places that say the same
	Status string `json:"status"`         // enforced, advisory or paper
	By     string `json:"by,omitempty"`   // file#job that checks it
	Why    string `json:"why,omitempty"`  // advisory: why it does not count
	key    string
}

type topic struct {
	id, say, sev string
	order, proof *regexp.Regexp
}

var topics = []topic{
	{"tests", "run the tests", "medium",
		regexp.MustCompile(`(?i)\b(run|execute|pass|passing|green|break|breaking|failing)\b[^.]{0,40}\b(tests?|test suite)\b|\b(tests?|test suite)\b[^.]{0,30}\b(must|should|have to|need to|has to)\s+(pass|be green|succeed|run)|\b(never|do not|don't)\b[^.]{0,30}\b(skip|disable|delete|comment out)\b[^.]{0,20}\btests?\b`),
		regexp.MustCompile(`(?i)\b(pytest|go test|gotestsum|(npm|pnpm|yarn|bun)( run)? test|jest|vitest|mocha|ava|playwright test|rspec|phpunit|pest|cargo (test|nextest)|ctest|dotnet test|mvnw? [^\n]*\b(test|verify|install|package)|gradlew? [^\n]*\b(test|check|build)\w*|cargoTest|cargoNextest|(scripts?|bin|tools|hack)/[\w-]*test\w*|tox|nox|make (test|check)|just test|task test|unittest|deno test|mix test|swift test|flutter test|bats|test-action)\b`)},
	{"secrets", "keep secrets out of the code", "medium",
		regexp.MustCompile(`(?i)\b(never|do not|don't|must not|mustn't|avoid)\b[^.;]{0,40}\b(commit|push|hard-?code|check in|expose|log|print|paste)\b[^.;]{0,40}\b(secrets?|credentials?|api[ _-]?keys?|tokens?|passwords?|\.env)\b|\b(secrets?|credentials?|api[ _-]?keys?|passwords?|tokens?)\b[^.]{0,30}\b(must not|must never|never|should not)\b[^.]{0,20}\b(be )?(committed|pushed|hard-?coded|logged|checked in|exposed)\b`),
		regexp.MustCompile(`(?i)\b(gitleaks|trufflehog|detect-secrets|ggshield|secretlint|git-secrets|talisman|kingfisher|noseyparker|secret[-_ ]?scan\w*)\b`)},
	{"vulns", "check dependencies for vulnerabilities", "medium",
		regexp.MustCompile(`(?i)\b(vulnerab\w*|cves?|security (audit|scan\w*)|dependency (audit|scan\w*)|audit (the )?(dependencies|packages))\b`),
		regexp.MustCompile(`(?i)\b(npm audit|pnpm audit|yarn (npm )?audit|pip-audit|safety check|govulncheck|cargo (audit|deny)|trivy|grype|osv-scanner|snyk|dependency-review|bundler?-audit|bundle audit|composer audit|audit-ci|codeql|semgrep|bandit|gosec|dependency-check)\b`)},
	{"lint", "lint the code", "low",
		regexp.MustCompile(`(?i)\b(lint|linter|linters|linting|linted)\b`),
		regexp.MustCompile(`(?i)\b((scripts?|bin|tools|hack)/[\w-]*lint\w*|lint\w*|ruff|flake8|pylint|eslint|biome|oxlint|golangci-lint|golangci|go vet|staticcheck|clippy|rubocop|shellcheck|hadolint|stylelint|markdownlint|ktlint|swiftlint|actionlint|yamllint|tflint|pre-commit|prek)\b`)},
	{"format", "keep the code formatted", "low",
		regexp.MustCompile(`(?i)\b(prettier|black|gofmt|goimports|gofumpt|rustfmt|cargo fmt|ruff format|clang-format|dprint)\b|\b(format|formatted|formatting)\b[^.]{0,25}\b(code|files?|changes|sources?)\b|\b(code|files?|changes)\b[^.]{0,25}\b(formatt?ed|formatting)\b|\bformatters?\b`),
		regexp.MustCompile(`(?i)\b(prettier|black|gofmt|goimports|gofumpt|rustfmt|cargo fmt|ruff format|clang-format|dprint|biome|fmt|format|pre-commit|prek)\b`)},
	{"types", "type-check the code", "low",
		regexp.MustCompile(`(?i)\b(type[- ]?check\w*|check[- ]?types|mypy|pyright|basedpyright|tsc|type hints?|type annotations?)\b`),
		regexp.MustCompile(`(?i)\b(mypy|pyright|basedpyright|tsc|vue-tsc|svelte-check|type-?check\w*|check-?types|pytype|flow check|sorbet|ty check)\b`)},
	{"commits", "write commit messages in the agreed format", "low",
		regexp.MustCompile(`(?i)conventional commits?|commit messages?\b[^.]{0,40}\b(must|should|format|follow|prefix|start with)`),
		regexp.MustCompile(`(?i)\b(pr[_ -]?title\w*|lint[_-]pr\w*|commitlint|semantic-pull-request|commitizen|cz check|gitlint|conventional-?commits?|commit-?check|pr-title\w*|lint-pr\w*)\b`)},
	{"coverage", "keep test coverage up", "low",
		regexp.MustCompile(`(?i)\bcoverage\b[^.]{0,40}(\d+\s?%|at least|above|below|must|keep|maintain|drop|decrease)|(\d+\s?%)[^.]{0,20}\bcoverage\b`),
		regexp.MustCompile(`(?i)(cov-fail-under|fail[-_]under|--cov\b|coverage|codecov|coveralls|\bc8\b|\bnyc\b|jacoco|tarpaulin|llvm-cov|kover)`)},
	{"changelog", "update the changelog", "low",
		regexp.MustCompile(`(?i)\b(update|add)\b[^.]{0,30}\b(changelog|changeset)\b|\b(changelog|changeset)\b[^.]{0,30}\b(entry|entries)\b[^.]{0,30}\b(must|should|required)`),
		regexp.MustCompile(`(?i)\b(changelog|changesets?|towncrier|release-please|semantic-release|git-cliff|newsfragments?|scriv|reno)\b`)},
	{"license", "keep license headers", "low",
		regexp.MustCompile(`(?i)license headers?|spdx[- ]headers?|copyright headers?`),
		regexp.MustCompile(`(?i)(license-?eye|addlicense|reuse lint|license-?header|licensei|spdx|header-?check|skywalking-eyes|copyright-?check)`)},
}

var (
	// A command an agent is told to run, judged by its words: tests, lint,
	// checks. Builds, dev servers and installs are not guardrails.
	reCheckKey  = regexp.MustCompile(`(?i)\b(test\w*|lint\w*|check\w*|fmt|format\w*|types?|typecheck|vet|audit|verify|validate|clippy|mypy|pyright|ruff|eslint|prettier|black|flake8|pylint|tsc|golangci-lint|staticcheck|shellcheck|hadolint|gitleaks|pre-commit|prek|tox|nox|pytest|jest|vitest|rspec|phpunit|biome|spell\w*|style|security|coverage|e2e|precommit)\b`)
	reFenceLang = regexp.MustCompile("^```\\s*(sh|bash|shell|console|zsh|terminal|cmd|powershell|ps1)?\\s*$")
	pkgBuiltins = map[string]bool{"install": true, "i": true, "ci": true, "add": true, "remove": true, "rm": true, "publish": true, "init": true, "update": true, "up": true,
		"upgrade": true, "link": true, "pack": true, "version": true, "outdated": true, "why": true, "list": true, "ls": true, "create": true, "dlx": true, "exec": true, "x": true, "start": true, "dev": true, "build": true, "serve": true, "preview": true}
	subTools = map[string]bool{"go": true, "cargo": true, "dotnet": true, "terraform": true, "tofu": true, "helm": true, "ruff": true, "deno": true, "mvn": true, "mvnw": true,
		"gradle": true, "gradlew": true, "mix": true, "swift": true, "flutter": true, "bazel": true, "nx": true, "turbo": true, "uv": true, "docker": true, "kubectl": true}
	// pre-commit hook ids that name a tool differently.
	hookAlias = map[string]string{"ruff": "ruff check", "ruff-check": "ruff check", "ruff-format": "ruff format", "go-fmt": "gofmt", "gofmt": "gofmt", "go-vet": "go vet",
		"golangci-lint": "golangci-lint", "go-unit-tests": "go test", "cargo-check": "cargo check", "clippy": "cargo clippy", "fmt": "cargo fmt", "rustfmt": "cargo fmt"}
	// Agent files that are always loaded: standing orders, not task recipes.
	reTaskRules = regexp.MustCompile(`(?i)(^|/)(SKILL\.md$|\.claude/(agents|commands|skills)/|\.github/(prompts|agents)/|\.agents/skills/|\.cursor/commands/)`)
)

var reTestFile = regexp.MustCompile(`(?i)([._-]test\.|[._-]spec\.|(^|/)test_[^/]*$|_test\.go$)`)

var (
	reScriptExt = regexp.MustCompile(`\.(sh|bash|py|ps1|js|mjs|ts|rb|pl)$`)
	reRunVerb   = regexp.MustCompile(`(?i)\b(run|runs|execute|call|invoke)\b`)
	// What a command's own name says it checks, when no known tool is named.
	keyWords = []struct {
		re    *regexp.Regexp
		topic string
	}{
		{regexp.MustCompile(`(?i)test|spec|e2e`), "tests"},
		{regexp.MustCompile(`(?i)lint|vet`), "lint"},
		{regexp.MustCompile(`(?i)fmt|format|prettier`), "format"},
		{regexp.MustCompile(`(?i)typecheck|type-check|check-types|tsc|mypy|pyright`), "types"},
		{regexp.MustCompile(`(?i)audit|vuln`), "vulns"},
		{regexp.MustCompile(`(?i)secret|leak`), "secrets"},
		{regexp.MustCompile(`(?i)cov`), "coverage"},
	}
)

// knownTools are programs a rule may tell an agent to run. A word in
// backticks that is not one of them (a test name, a config key, a commit
// type) is not a command.
var knownTools = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range strings.Fields(`pytest py.test ruff mypy pyright basedpyright black isort flake8 pylint bandit tox nox coverage pre-commit prek
		eslint prettier tsc vue-tsc svelte-check jest vitest mocha ava playwright cypress biome oxlint oxfmt stylelint markdownlint markdownlint-cli2
		golangci-lint staticcheck gofmt goimports gofumpt govulncheck gotestsum shellcheck shfmt hadolint actionlint yamllint tflint checkov trivy
		gitleaks trufflehog semgrep codespell commitlint rubocop rspec rake phpunit pest phpstan psalm ktlint detekt swiftlint swiftformat
		clang-format clang-tidy cppcheck ctest dune deno bats cargo go npm pnpm yarn bun uv poetry pipenv pdm hatch rye pixi
		make just task mage dotnet mvn mvnw gradle gradlew mix swift flutter dart bazel nx turbo lerna bundle composer zig nix ultracite lefthook husky`) {
		m[t] = true
	}
	return m
}()

var (
	// An order: a must, a never, or a line that starts with a verb.
	reImperVerb = regexp.MustCompile(`(?i)^(\d+[.)]\s*|[-*+]\s+)?(\*\*)?(run|use|ensure|make sure|keep|add|write|update|follow|check|verify|format|lint|test|type-?check|execute|before|after|always|never|don't|do not|please|you must|must|prefer|avoid|commit|push|call|invoke|fix|validate|confirm)\b`)
	reBullet    = regexp.MustCompile(`^(\d+[.)]\s*|[-*+]\s+|\|\s*)?(\*\*)?`)
	// "Never use `bun test` directly": a command named to forbid it.
	reNegBefore = regexp.MustCompile("(?i)\\b(never|not|don't|avoid|instead of|rather than|no longer|without|forbidden|prohibited)\\b[^`]{0,40}$")
)

func imperative(t string) bool { return reImper.MatchString(t) || reImperVerb.MatchString(t) }

// categoryOf files a command under the kind of check it is.
func categoryOf(c, k string) string {
	for _, tp := range topics {
		if tp.proof.MatchString(c) || tp.proof.MatchString(k) {
			return tp.id
		}
	}
	for _, kw := range keyWords {
		if kw.re.MatchString(k) {
			return kw.topic
		}
	}
	return "command"
}

// cmdKey reduces a command line to what it runs: "uv run pytest -q" and
// "pytest tests/" are both pytest, "pnpm lint" and "npm run lint" are both
// the package script lint, "make -C api test" is the make target test.
func cmdKey(s string) string {
	s = strings.NewReplacer("$(MAKE)", "make", "${MAKE}", "make", "`", " ").Replace(s)
	f := strings.Fields(strings.TrimSpace(s))
	for len(f) > 0 && (f[0] == "$" || f[0] == ">" || f[0] == "sudo" || f[0] == "time" || f[0] == "env" || f[0] == "exec" ||
		strings.Contains(f[0], "=") && !strings.HasPrefix(f[0], "-")) {
		f = f[1:]
	}
strip:
	for len(f) > 1 {
		switch {
		case f[0] == "npx" || f[0] == "bunx" || f[0] == "pnpx":
			f = f[1:]
			for len(f) > 1 && strings.HasPrefix(f[0], "-") {
				f = f[1:]
			}
		case (f[0] == "uv" || f[0] == "poetry" || f[0] == "pipenv" || f[0] == "pdm" || f[0] == "hatch" || f[0] == "rye" || f[0] == "pixi") && f[1] == "run":
			f = f[2:]
		case (f[0] == "python" || f[0] == "python3" || f[0] == "py") && f[1] == "-m":
			f = f[2:]
		case f[0] == "bundle" && f[1] == "exec":
			f = f[2:]
		case (f[0] == "pnpm" || f[0] == "yarn" || f[0] == "npm" || f[0] == "bun") && (f[1] == "exec" || f[1] == "dlx" || f[1] == "x"):
			f = f[2:]
		default:
			break strip
		}
	}
	if len(f) == 0 {
		return ""
	}
	tool := path.Base(f[0])
	if strings.ContainsAny(tool, "$(){}[]<>|&;'\"") || strings.HasPrefix(tool, "-") || strings.HasPrefix(tool, "#") {
		return ""
	}
	args := f[1:]
	first := func(skipPairs ...string) string {
		for i := 0; i < len(args); i++ {
			a := args[i]
			if has(skipPairs, a) {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
				continue
			}
			return a
		}
		return ""
	}
	switch tool {
	case "npm", "pnpm", "yarn", "bun":
		if len(args) > 0 && (args[0] == "run" || args[0] == "run-script") {
			args = args[1:]
		}
		a := first("--filter", "-F", "--workspace", "-w", "--prefix", "-C", "--dir")
		if a == "" || pkgBuiltins[a] && a != "test" {
			if a == "audit" || len(args) > 0 && args[0] == "audit" {
				return "pkg audit"
			}
			return ""
		}
		if a == "audit" {
			return "pkg audit"
		}
		return "pkg:" + a
	case "make", "just", "task", "mage":
		if t := first("-C", "-f", "--directory", "--file", "--justfile", "-d", "--dir", "--taskfile", "-t"); t != "" {
			return tool + ":" + t
		}
		return tool
	}
	// The wrapper and the tool are one: ./mvnw test is mvn test.
	switch tool {
	case "mvnw":
		tool = "mvn"
	case "gradlew":
		tool = "gradle"
	case "py.test":
		tool = "pytest"
	}
	if subTools[tool] {
		if a := first(); a != "" {
			return tool + " " + strings.TrimPrefix(a, ":")
		}
	}
	return tool
}

// implied lists what a build task also runs: Gradle's build runs check and
// test, Maven's later phases run the earlier ones.
var implied = map[string][]string{
	"gradle build": {"gradle check", "gradle test"}, "gradle check": {"gradle test"},
	"mvn verify": {"mvn test"}, "mvn install": {"mvn test", "mvn verify"}, "mvn deploy": {"mvn test", "mvn verify"},
	"mvn package": {"mvn test"}, "cargo nextest": {"cargo test"},
}

// segments splits shell into the commands it runs.
func segments(text string) []string {
	var out []string
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		for _, a := range strings.FieldsFunc(ln, func(r rune) bool { return r == ';' || r == '|' || r == '&' }) {
			if a = strings.TrimSpace(a); a != "" {
				out = append(out, a)
			}
		}
	}
	return out
}

type evidence struct {
	keys map[string]bool
	text string
}

// guardian opens up what a CI step runs: package scripts, make, just and
// task targets, pre-commit hooks, scripts and local actions.
type guardian struct {
	rp       *repo
	pkg      map[string]string   // package script -> command
	make     map[string][]string // make target -> recipe lines and "make:dep"
	just     map[string][]string
	task     map[string][]string
	hooks    []string
	readOnce bool
}

func (g *guardian) read() {
	if g.readOnce {
		return
	}
	g.readOnce = true
	g.pkg = map[string]string{}
	g.make, g.just, g.task = map[string][]string{}, map[string][]string{}, map[string][]string{}
	var files []string
	for f := range g.rp.text {
		files = append(files, f)
	}
	// The root first: its scripts and targets win over a package's.
	sort.Slice(files, func(i, j int) bool {
		di, dj := strings.Count(files[i], "/"), strings.Count(files[j], "/")
		if di != dj {
			return di < dj
		}
		return files[i] < files[j]
	})
	for _, f := range files {
		s := g.rp.text[f]
		switch b := path.Base(f); {
		case b == "package.json":
			var p struct {
				Scripts map[string]string `json:"scripts"`
			}
			if json.Unmarshal([]byte(s), &p) == nil {
				for k, v := range p.Scripts {
					if _, ok := g.pkg[k]; !ok {
						g.pkg[k] = v
					}
				}
			}
		case b == "Makefile" || b == "makefile" || b == "GNUmakefile" || strings.HasSuffix(b, ".mk"):
			recipes(s, "\t", "make:", g.make)
		case strings.EqualFold(b, "justfile") || b == ".justfile":
			recipes(s, " \t", "just:", g.just)
		case b == "Taskfile.yml" || b == "Taskfile.yaml" || b == "taskfile.yml":
			var t struct {
				Tasks map[string]struct {
					Cmds []any `yaml:"cmds"`
					Deps []any `yaml:"deps"`
				} `yaml:"tasks"`
			}
			if yaml.Unmarshal([]byte(s), &t) == nil {
				for name, tk := range t.Tasks {
					if _, ok := g.task[name]; ok {
						continue
					}
					var body []string
					for _, c := range append(tk.Cmds, tk.Deps...) {
						switch v := c.(type) {
						case string:
							body = append(body, v)
						case map[string]any:
							if s, ok := v["cmd"].(string); ok {
								body = append(body, s)
							}
							if s, ok := v["task"].(string); ok {
								body = append(body, "task:"+s)
							}
						}
					}
					g.task[name] = body
				}
			}
		case b == ".pre-commit-config.yaml" || b == ".pre-commit-config.yml":
			var pc struct {
				Repos []struct {
					Hooks []struct {
						ID    string `yaml:"id"`
						Entry string `yaml:"entry"`
					} `yaml:"hooks"`
				} `yaml:"repos"`
			}
			if yaml.Unmarshal([]byte(s), &pc) == nil {
				for _, r := range pc.Repos {
					for _, h := range r.Hooks {
						g.hooks = append(g.hooks, h.ID)
						if h.Entry != "" {
							g.hooks = append(g.hooks, h.Entry)
						}
					}
				}
			}
		}
	}
}

// recipes reads make- or just-style targets: "name: deps" and the indented
// lines under it.
func recipes(text, indent, prefix string, into map[string][]string) {
	var cur []string
	var names []string
	flush := func() {
		for _, n := range names {
			if _, ok := into[n]; !ok {
				into[n] = cur
			}
		}
	}
	for _, ln := range strings.Split(text, "\n") {
		if ln != "" && strings.ContainsRune(indent, rune(ln[0])) {
			if names != nil {
				cur = append(cur, strings.TrimSpace(ln))
			}
			continue
		}
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		i := strings.Index(t, ":")
		if i <= 0 || strings.HasPrefix(t[i:], ":=") || strings.HasPrefix(t[i:], "::=") || strings.ContainsAny(t[:i], "=$") {
			if names != nil {
				flush()
				names = nil
			}
			continue
		}
		if names != nil {
			flush()
		}
		cur = nil
		names = nil
		for _, n := range strings.Fields(t[:i]) {
			n = strings.TrimPrefix(n, "@")
			if !strings.HasPrefix(n, ".") {
				names = append(names, n)
			}
		}
		if prefix == "just:" && len(names) > 1 {
			names = names[:1] // the rest are parameters
		}
		rest := strings.TrimPrefix(t[i+1:], ":")
		rest, _, _ = strings.Cut(rest, "#")
		for _, d := range strings.Fields(strings.Split(rest, ";")[0]) {
			if d != "|" && !strings.Contains(d, "$") {
				cur = append(cur, prefix+strings.TrimSuffix(d, ":"))
			}
		}
	}
	if names != nil {
		flush()
	}
}

// open adds what a command key leads to, a few levels deep.
func (g *guardian) open(key string, ev *evidence, depth int) {
	if key == "" || depth > 5 {
		return
	}
	ev.keys[key] = true
	for _, k := range implied[key] {
		ev.keys[k] = true
	}
	g.read()
	addLines := func(lines []string) {
		for _, l := range lines {
			if k, ok := strings.CutPrefix(l, "make:"); ok && !strings.Contains(l, " ") {
				g.open("make:"+k, ev, depth+1)
				continue
			}
			if k, ok := strings.CutPrefix(l, "just:"); ok && !strings.Contains(l, " ") {
				g.open("just:"+k, ev, depth+1)
				continue
			}
			if k, ok := strings.CutPrefix(l, "task:"); ok && !strings.Contains(l, " ") {
				g.open("task:"+k, ev, depth+1)
				continue
			}
			ev.text += "\n" + l
			for _, seg := range segments(l) {
				if k := cmdKey(seg); k != "" && !ev.keys[k] {
					g.open(k, ev, depth+1)
				}
			}
		}
	}
	tool, target, _ := strings.Cut(key, ":")
	switch tool {
	case "pkg":
		for _, k := range []string{"pre" + target, target, "post" + target} {
			if s, ok := g.pkg[k]; ok {
				addLines([]string{s})
			}
		}
	case "make":
		addLines(g.make[target])
	case "just":
		addLines(g.just[target])
	case "task":
		addLines(g.task[target])
	case "pre-commit", "prek":
		for _, h := range g.hooks {
			ev.text += "\n" + h
			ev.keys[h] = true
			if a := hookAlias[h]; a != "" {
				ev.keys[a] = true
			}
			if k := cmdKey(h); k != "" {
				ev.keys[k] = true
			}
		}
	case "earthly":
		for f, s := range g.rp.text {
			if path.Base(f) == "Earthfile" {
				addLines(strings.Split(s, "\n"))
			}
		}
	case "nix":
		if s, ok := g.rp.text["flake.nix"]; ok {
			ev.text += "\n" + s // the checks a flake defines
		}
	case "tox", "nox":
		for _, f := range []string{"tox.ini", "noxfile.py"} {
			if s, ok := g.rp.text[f]; ok {
				addLines(strings.Split(s, "\n"))
			}
		}
	}
}

// withText is the text values handed to an action or a called workflow:
// a command passed as an input (command: npm test) is run too.
func withText(n *yaml.Node) string {
	var b strings.Builder
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return ""
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if v := deref(n.Content[i+1]); v != nil && v.Kind == yaml.ScalarNode {
			b.WriteString(v.Value)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// stepEvidence is everything one CI step runs, opened up.
func (g *guardian) stepEvidence(s *Step) *evidence {
	ev := &evidence{keys: map[string]bool{}, text: s.Name + "\n" + s.Uses + "\n" + s.run}
	if wt := withText(s.with); wt != "" {
		ev.text += "\n" + wt
		for _, seg := range segments(wt) {
			g.open(cmdKey(seg), ev, 1)
		}
	}
	if s.Uses != "" {
		name := s.Uses
		name, _, _ = strings.Cut(name, "@")
		if strings.HasPrefix(name, "./") {
			if t, ok := g.rp.text[strings.TrimPrefix(name, "./")+"/action.yml"]; ok {
				ev.text += "\n" + t
				for _, seg := range segments(t) {
					g.open(cmdKey(seg), ev, 1)
				}
			}
		}
		base := strings.TrimSuffix(path.Base(name), "-action")
		ev.keys[base] = true
		if base == "action" && strings.Contains(name, "pre-commit") {
			g.open("pre-commit", ev, 1)
		}
	}
	for _, seg := range segments(s.run) {
		g.open(cmdKey(seg), ev, 0)
	}
	// docker build -f Dockerfile.ci: the RUN lines are part of the job.
	for _, m := range reDockerFile.FindAllStringSubmatch(s.run, -1) {
		if t, ok := g.rp.text[strings.TrimPrefix(m[1], "./")]; ok {
			for _, ln := range strings.Split(t, "\n") {
				if r, ok := strings.CutPrefix(strings.TrimSpace(ln), "RUN "); ok {
					ev.text += "\n" + r
					for _, seg := range segments(r) {
						g.open(cmdKey(seg), ev, 1)
					}
				}
			}
		}
	}
	for _, sc := range s.Scripts {
		t := g.rp.text[sc]
		ev.text += "\n" + t
		if ext := path.Ext(sc); ext == ".sh" || ext == ".bash" || ext == ".ps1" {
			for _, seg := range segments(t) {
				g.open(cmdKey(seg), ev, 1)
			}
		}
	}
	return ev
}

var reDockerFile = regexp.MustCompile(`docker\s+(?:buildx\s+)?build\b[^\n]*?(?:-f|--file)[ =](\S+)`)

// covered says whether CI runs a command or, for a script made of other
// commands (validate: typecheck && lint && test), every one of its parts.
func (g *guardian) covered(key string, ci map[string]bool, depth int) bool {
	if ci[key] {
		return true
	}
	if depth > 4 {
		return false
	}
	g.read()
	tool, target, _ := strings.Cut(key, ":")
	var body []string
	switch tool {
	case "pkg":
		if s, ok := g.pkg[target]; ok {
			body = []string{s}
		}
	case "make":
		body = g.make[target]
	case "just":
		body = g.just[target]
	case "task":
		body = g.task[target]
	}
	parts := 0
	for _, l := range body {
		if k, ok := strings.CutPrefix(l, tool+":"); ok && !strings.Contains(l, " ") {
			parts++
			if !g.covered(tool+":"+k, ci, depth+1) {
				return false
			}
			continue
		}
		for _, seg := range segments(l) {
			k := cmdKey(seg)
			if k == "" || !reCheckKey.MatchString(k) {
				continue // cd, echo, builds: not part of the check
			}
			parts++
			if !g.covered(k, ci, depth+1) {
				return false
			}
		}
	}
	return parts > 0
}

// gating says whether a workflow runs on the changes themselves, and why not.
func gating(w *Workflow, j *Job) (bool, string) {
	if w.Kind == "gitlab" {
		if j.Manual {
			return false, "started by hand"
		}
		return true, ""
	}
	if path.Base(w.File) == "copilot-setup-steps.yml" {
		return false, "prepares the agent's machine, checks nothing"
	}
	for _, t := range w.Triggers {
		switch t {
		case "push":
			if !w.tagOnly {
				return true, ""
			}
		case "pull_request", "pull_request_target", "merge_group", "workflow_call":
			return true, ""
		}
	}
	if w.tagOnly {
		return false, "runs only on release tags, after the change is in"
	}
	if has(w.Triggers, "schedule") {
		return false, "runs on a schedule, after the change is in"
	}
	return false, "runs only when started by hand"
}

// standingOrders: agent files loaded on every task. Skills, agent
// definitions and prompts are recipes for one kind of task.
func standingOrders(rf *RuleFile) bool {
	return rf.Auto && !reTaskRules.MatchString(rf.File)
}

// findGuards reads the rules and sets each against the CI.
func findGuards(rep *Report, rp *repo) []*Guard {
	var found []*Guard
	seen := map[string]*Guard{}
	keep := func(g *Guard) {
		id := g.Topic + "\x00" + g.key
		if prev := seen[id]; prev != nil {
			prev.More++
			return
		}
		seen[id] = g
		found = append(found, g)
	}
	var files []*RuleFile
	for _, rf := range rep.Rules {
		if standingOrders(rf) {
			files = append(files, rf)
		}
	}
	// The root's files first, so the place shown is the one people know.
	sort.SliceStable(files, func(i, j int) bool { return strings.Count(files[i].File, "/") < strings.Count(files[j].File, "/") })
	for _, rf := range files {
		lines := strings.Split(rp.text[rf.File], "\n")
		fence, shellFence := false, false
		for i, ln := range lines {
			t := strings.TrimSpace(ln)
			if strings.HasPrefix(t, "```") {
				if !fence {
					shellFence = reFenceLang.MatchString(t)
				}
				fence = !fence
				continue
			}
			var cmds []string
			if fence {
				if shellFence {
					c, _, _ := strings.Cut(strings.TrimPrefix(t, "$ "), " #")
					cmds = append(cmds, c)
				}
			} else {
				for _, m := range reTick.FindAllStringSubmatch(ln, -1) {
					cmds = append(cmds, m[1])
				}
			}
			short := t
			if len(short) > 200 {
				short = short[:197] + "…"
			}
			hasCmd := map[string]bool{}
			order := imperative(t)
			for _, c := range cmds {
				c = strings.TrimSpace(c)
				// In prose, a command counts in an order, or when it heads a
				// list item ("- `pnpm check-types` - type check"). In a shell
				// block every line is a command to run.
				if !fence && !order && !strings.HasPrefix(reBullet.ReplaceAllString(t, ""), "`"+c) {
					continue
				}
				if i := strings.Index(t, "`"+c); !fence && i >= 0 && reNegBefore.MatchString(t[:i]) {
					continue
				}
				if !strings.Contains(c, " ") {
					// One word: a tool (pytest), or a script the line says to run.
					// A path such as src/checkout/ or 	ests/conftest.py is not a command.
					isScript := reScriptExt.MatchString(c)
					if reTestFile.MatchString(c) {
						continue // a test file, run by the test runner, not by hand
					}
					if strings.HasSuffix(c, "/") || (strings.ContainsAny(c, "/.") && !isScript) || isScript && !reRunVerb.MatchString(t) {
						continue
					}
				}
				k := cmdKey(c)
				if k == "" || !reCheckKey.MatchString(k) || strings.HasPrefix(k, "git") {
					continue
				}
				if tool, _, _ := strings.Cut(strings.Fields(k)[0], ":"); tool == "pkg" {
					tool = "npm"
				} else if !knownTools[tool] && !reScriptExt.MatchString(tool) {
					continue
				}
				cat := categoryOf(c, k)
				hasCmd[cat] = true
				keep(&Guard{Topic: cat, Cmd: strings.TrimSpace(c), Say: "run " + strings.TrimSpace(c), Text: short, File: rf.File, Line: i + 1, key: k})
			}
			if fence {
				continue
			}
			for _, tp := range topics {
				if order && !hasCmd[tp.id] && tp.order.MatchString(t) {
					keep(&Guard{Topic: tp.id, Say: tp.say, Text: short, File: rf.File, Line: i + 1, key: ""})
				}
			}
		}
	}
	if len(found) == 0 {
		return nil
	}

	// What every CI step runs.
	g := &guardian{rp: rp}
	type place struct {
		w   *Workflow
		j   *Job
		s   *Step
		ev  *evidence
		ok  bool
		why string
	}
	var places []place
	var outside []string    // called workflows from other repositories
	var blackBoxes []string // outside actions named for building or checking
	// pre-commit.ci runs the hooks on every pull request as an app.
	if pc := rp.text[".pre-commit-config.yaml"]; regexp.MustCompile(`(?m)^ci:`).MatchString(pc) || strings.Contains(pc, "pre-commit.ci") {
		app := &Workflow{File: ".pre-commit-config.yaml", Kind: "app"}
		j := &Job{ID: "pre-commit.ci"}
		s := &Step{Name: "pre-commit.ci", run: "pre-commit run --all-files"}
		places = append(places, place{w: app, j: j, s: s, ev: g.stepEvidence(s), ok: true})
	}
	for _, w := range rep.Workflows {
		for _, j := range w.Jobs {
			ok, why := gating(w, j)
			steps := j.Steps
			if j.Uses != "" && len(steps) == 0 {
				// A job that calls another workflow: what it hands over counts.
				steps = []*Step{{Name: j.ID, Uses: j.Uses, with: j.with}}
				if ok && !strings.HasPrefix(j.Uses, "./") && !strings.HasPrefix(j.Uses, "trigger") && reOutsideCI.MatchString(path.Base(strings.Split(j.Uses, "@")[0])) {
					outside = append(outside, w.File+"#"+j.ID+"\x00"+j.Uses)
				}
			}
			for _, s := range steps {
				if ok && s.Uses != "" && !strings.HasPrefix(s.Uses, "./") && reBlackBox.MatchString(reCheckout.ReplaceAllString(path.Base(strings.Split(s.Uses, "@")[0]), "")) {
					blackBoxes = append(blackBoxes, w.File+"#"+j.ID+"\x00"+strings.Split(s.Uses, "@")[0])
				}
				pl := place{w: w, j: j, s: s, ev: g.stepEvidence(s), ok: ok, why: why}
				if s.COE {
					pl.ok, pl.why = false, "allowed to fail"
				}
				places = append(places, pl)
			}
		}
	}
	// Every command that gating CI runs, for scripts made of parts.
	ciKeys := map[string]bool{}
	ciBy := ""
	for _, p := range places {
		if p.ok {
			for k := range p.ev.keys {
				ciKeys[k] = true
			}
			if ciBy == "" && p.w.Kind != "app" {
				ciBy = p.w.File + "#" + p.j.ID
			}
		}
	}
	byTopic := map[string]topic{}
	for _, tp := range topics {
		byTopic[tp.id] = tp
	}
	for _, gd := range found {
		gd.Status = "paper"
		tp, hasTopic := byTopic[gd.Topic]
		// on says whether a line of a step's own shell is where the rule is met.
		on := func(ln string, exact bool) bool {
			if exact {
				return strings.Contains(" "+cmdKeysOf(ln)+" ", " "+gd.key+" ")
			}
			return hasTopic && tp.proof.MatchString(ln)
		}
		// A script made of parts that CI runs one by one.
		if gd.key != "" && !ciKeys[gd.key] && g.covered(gd.key, ciKeys, 0) {
			gd.Status, gd.By, gd.Why = "enforced", ciBy, ""
			gd.Why = "CI runs each of its parts"
			continue
		}
		// The command itself first, then, failing that, its kind of check
		// run some other way: the rule says `npm run lint`, CI runs eslint.
		var order []place
		for _, p := range places {
			if gd.key != "" && p.ev.keys[gd.key] {
				order = append(order, p)
			}
		}
		exactN := len(order)
		// Only when the command runs nowhere does another tool of its kind
		// count: mypy run nightly is not made a guard by tsc on pull requests.
		if hasTopic && exactN == 0 {
			for _, p := range places {
				if !(gd.key != "" && p.ev.keys[gd.key]) && tp.proof.MatchString(p.ev.text) {
					order = append(order, p)
				}
			}
		}
		for n, p := range order {
			exact := n < exactN
			// Muted when every line of the step's shell that meets the rule
			// throws the result away (|| true). Met inside a script: not muted.
			hit, quiet := 0, 0
			for _, ln := range strings.Split(p.s.run, "\n") {
				ln = strings.TrimSpace(ln)
				if !on(ln, exact) {
					continue
				}
				hit++
				if reMuted.MatchString(ln) || reOrTrue.MatchString(ln) {
					quiet++
				}
			}
			muted := hit > 0 && hit == quiet
			by := p.w.File + "#" + p.j.ID
			switch {
			case p.ok && !muted:
				gd.Status, gd.By, gd.Why = "enforced", by, ""
			case gd.Status == "paper":
				gd.Status, gd.By, gd.Why = "advisory", by, nz(p.why, "cannot fail: the result is thrown away")
			}
			if gd.Status == "enforced" {
				break
			}
		}
	}
	// CI that hands its work to a workflow in another repository, or runs on
	// a system this scan does not read, may check the rule there: say so
	// rather than claim either way.
	other := otherCI(rp)
	for _, gd := range found {
		if gd.Status != "paper" {
			continue
		}
		switch {
		case len(outside) > 0:
			by, uses, _ := strings.Cut(outside[0], "\x00")
			gd.Status, gd.By, gd.Why = "outside", by, "CI hands work to "+uses+"; what that runs is not in this repository"
		case other != "":
			gd.Status, gd.Why = "outside", "CI also runs on "+other+", which this scan does not read"
		case checkActions[gd.Topic] && len(blackBoxes) > 0:
			by, uses, _ := strings.Cut(blackBoxes[0], "\x00")
			gd.Status, gd.By, gd.Why = "outside", by, "uses "+uses+", which may run it"
		}
	}
	sort.SliceStable(found, func(i, j int) bool {
		r := map[string]int{"paper": 0, "outside": 1, "advisory": 2, "enforced": 3}
		return r[found[i].Status] < r[found[j].Status]
	})
	return found
}

var reOrTrue = regexp.MustCompile(`\|\|\s*(true|:|exit 0)\s*$`)

func cmdKeysOf(line string) string {
	var ks []string
	for _, s := range segments(line) {
		ks = append(ks, cmdKey(s))
	}
	return strings.Join(ks, " ")
}

// checkGuards turns the rules that live on paper only into findings: one
// per kind of rule, so "run the tests" said in four files is one finding.
func checkGuards(rep *Report) []*Finding {
	groups := map[string][]*Guard{}
	var order []string
	for _, g := range rep.Guards {
		if g.Status != "paper" {
			continue
		}
		if groups[g.Topic] == nil {
			order = append(order, g.Topic)
		}
		groups[g.Topic] = append(groups[g.Topic], g)
	}
	var out []*Finding
	for _, id := range order {
		gs := groups[id]
		var said, where []string
		for _, g := range gs {
			s := fmt.Sprintf("%s:%d", g.File, g.Line)
			if g.Cmd != "" {
				s = "`" + g.Cmd + "` (" + s + ")"
			}
			said = append(said, s)
			if !has(where, g.File) {
				where = append(where, g.File)
			}
		}
		more := 0
		for _, g := range gs {
			more += g.More
		}
		also := ""
		if more > 0 {
			also = fmt.Sprintf(" The same is said in %d more %s.", more, plural(more, "place", "places"))
		}
		f := &Finding{Layer: "paper", Rule: "paper-rule", File: gs[0].File, Line: gs[0].Line, Where: where}
		noCI := len(rep.Workflows) == 0
		if tp, ok := topicByID(id); ok {
			f.Sev = tp.sev
			f.Title = fmt.Sprintf("Agents are told to %s, but no CI job does", tp.say)
			nothing := " Nothing in CI runs " + topicTools[id]
			if noCI {
				f.Title = fmt.Sprintf("Agents are told to %s, and there is no CI to check it", tp.say)
				nothing = " The repository has no CI at all"
			}
			f.Detail = "\u201c" + gs[0].Text + "\u201d. Said at " + list(said, 5) + "." + also + nothing + ", so the rule holds only while an agent remembers it."
			if id == "secrets" {
				f.Detail += " Push protection set up on the forge would also count, and a scan of files cannot see it."
			}
		} else {
			f.Sev = "low"
			f.Title = fmt.Sprintf("%d %s agents are told to run %s never run in CI", len(gs), plural(len(gs), "command", "commands"), plural(len(gs), "is", "are"))
			f.Detail = list(said, 6) + "." + also + " The rule says to run them; no CI job does, so a change that breaks them still goes green."
		}
		f.Fix = "Add the check to a CI job that runs on every change, or remove the rule so agents and people stop trusting it."
		out = append(out, f)
	}
	return out
}

// Kinds of check an outside build action may well run inside.
var checkActions = map[string]bool{"tests": true, "lint": true, "format": true, "types": true, "coverage": true}

var (
	reBlackBox = regexp.MustCompile(`(?i)(^|[-_./])(tests?|checks?|lint\w*|verify|quality)([-_.]|$)`)
	// A called workflow from elsewhere that builds or checks the code.
	reOutsideCI = regexp.MustCompile(`(?i)(^|[-_./])(tests?|checks?|lint\w*|verify|quality|ci|build|rake|gradle|maven|java|python|node|go|rust|contracts?)([-_.]|$)`)
)

// otherCI names CI systems whose files this scan does not read.
func otherCI(rp *repo) string {
	var names []string
	for _, c := range []struct{ name, path string }{{"Buildkite", ".buildkite"}, {"Jenkins", "Jenkinsfile"}, {"CircleCI", ".circleci"},
		{"Travis CI", ".travis.yml"}, {"Azure Pipelines", "azure-pipelines.yml"}, {"Bitbucket Pipelines", "bitbucket-pipelines.yml"},
		{"Drone", ".drone.yml"}, {"Woodpecker", ".woodpecker"}, {"Woodpecker", ".woodpecker.yml"}, {"AppVeyor", "appveyor.yml"}, {"Cirrus CI", ".cirrus.yml"}} {
		if rp.exists(c.path) && !has(names, c.name) {
			names = append(names, c.name)
		}
	}
	return strings.Join(names, ", ")
}

var topicTools = map[string]string{"tests": "a test runner", "secrets": "a secret scanner", "vulns": "a dependency or vulnerability scanner", "lint": "a linter",
	"format": "a formatter check", "types": "a type checker", "commits": "a commit message check", "coverage": "a coverage threshold", "changelog": "a changelog check", "license": "a license header check"}

func topicByID(id string) (topic, bool) {
	for _, tp := range topics {
		if tp.id == id {
			return tp, true
		}
	}
	return topic{}, false
}
