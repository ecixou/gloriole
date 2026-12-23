package main

import (
	"strings"
	"testing"
)

func TestCommandKeys(t *testing.T) {
	for in, want := range map[string]string{
		"uv run pytest -q tests/":            "pytest",
		"python -m pytest":                   "pytest",
		"pnpm lint":                          "pkg:lint",
		"npm run lint -- --fix":              "pkg:lint",
		"yarn test":                          "pkg:test",
		"npm test":                           "pkg:test",
		"npm ci":                             "",
		"pnpm --filter web test":             "pkg:test",
		"make -C api test":                   "make:test",
		"$(MAKE) lint":                       "make:lint",
		"go test -race ./...":                "go test",
		"cargo clippy -- -D warnings":        "cargo clippy",
		"./gradlew check":                    "gradle check",
		"./mvnw -B verify":                   "mvn verify",
		"CI=1 npx eslint .":                  "eslint",
		"$ ruff check .":                     "ruff check",
		"MINA_PROFILE=dev dune runtest src/": "dune",
	} {
		if got := cmdKey(in); got != want {
			t.Errorf("cmdKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func guardsOf(r *Report) map[string]*Guard {
	m := map[string]*Guard{}
	for _, g := range r.Guards {
		m[nz(g.Cmd, g.Topic)] = g
	}
	return m
}

func TestRulesOnPaperAndInCI(t *testing.T) {
	root := t.TempDir()
	write(t, root, "AGENTS.md", strings.Join([]string{
		"# Rules",
		"- Always run `make lint` before you push.",
		"- Run `pnpm validate` before opening a pull request.",
		"- Never commit secrets or API keys.",
		"- Use `cargo fmt` to format Rust code.",
		"- Never use `bun test` directly; it skips the build.",
		"- Keep `src/checkout/` free of payment logic.",
		"- Type-check with `mypy` before committing.",
		"",
		"```bash",
		"npm test   # unit tests",
		"npm run dev",
		"```",
	}, "\n"))
	write(t, root, "Makefile", "lint: vet\n\tgolangci-lint run\nvet:\n\tgo vet ./...\n")
	write(t, root, "package.json", `{"scripts":{"test":"vitest run","typecheck":"tsc --noEmit","validate":"pnpm typecheck && pnpm test","dev":"vite"}}`)
	write(t, root, ".github/workflows/ci.yml", `on: [pull_request]
permissions: {contents: read}
jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: make lint
      - run: pnpm run typecheck
      - run: npm test
      - run: cargo fmt --check || true
`)
	write(t, root, ".github/workflows/nightly.yml", `on:
  schedule: [{cron: "0 3 * * *"}]
permissions: {contents: read}
jobs:
  types:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: mypy src
`)
	r, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	g := guardsOf(r)
	want := map[string]string{
		"make lint":     "enforced", // the target, run by CI
		"pnpm validate": "enforced", // its parts, run one by one
		"npm test":      "enforced", // from a shell block
		"cargo fmt":     "advisory", // || true
		"mypy":          "advisory", // only on a schedule
		"secrets":       "paper",
	}
	for k, st := range want {
		if g[k] == nil {
			t.Errorf("no guard for %q; have %v", k, guardNames(g))
			continue
		}
		if g[k].Status != st {
			t.Errorf("%s: status %s (%s), want %s", k, g[k].Status, g[k].Why, st)
		}
	}
	for _, k := range []string{"bun test", "npm run dev", "src/checkout/"} {
		if g[k] != nil {
			t.Errorf("%q is not a rule to run: %+v", k, g[k])
		}
	}
	if g["make lint"] != nil && g["make lint"].By != ".github/workflows/ci.yml#check" {
		t.Errorf("checked by %q", g["make lint"].By)
	}
	var paper *Finding
	for _, f := range r.Findings {
		if f.Rule == "paper-rule" {
			if paper != nil {
				t.Errorf("one paper finding expected, also %q", f.Title)
			}
			paper = f
		}
	}
	if paper == nil || !strings.Contains(paper.Title, "secrets") || paper.Layer != "paper" || paper.Sev != "medium" {
		t.Errorf("paper finding: %+v", paper)
	}
	if r.Totals.Guards == 0 || r.Totals.GuardsEnforced != 3 {
		t.Errorf("totals: %d guards, %d enforced", r.Totals.Guards, r.Totals.GuardsEnforced)
	}
}

func guardNames(m map[string]*Guard) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRulesWithoutAnyCI(t *testing.T) {
	root := t.TempDir()
	write(t, root, "CLAUDE.md", "Always run the tests before you commit.\n")
	r, _ := Scan(root)
	f := rules(r)["paper-rule"]
	if f == nil || !strings.Contains(f.Title, "no CI") {
		t.Errorf("got %+v", f)
	}
}

func TestRulesCheckedWhereWeCannotSee(t *testing.T) {
	root := t.TempDir()
	write(t, root, "AGENTS.md", "Always run `pytest` before you commit.\n")
	write(t, root, ".buildkite/pipeline.yml", "steps:\n  - command: pytest\n")
	r, _ := Scan(root)
	if g := guardsOf(r)["pytest"]; g == nil || g.Status != "outside" || !strings.Contains(g.Why, "Buildkite") {
		t.Errorf("got %+v", g)
	}
	if rules(r)["paper-rule"] != nil {
		t.Error("a rule that may be checked elsewhere is not a finding")
	}

	root = t.TempDir()
	write(t, root, "AGENTS.md", "- Always run `ruff check .` before pushing.\n")
	write(t, root, ".pre-commit-config.yaml", "ci:\n  autofix_prs: true\nrepos:\n  - repo: https://github.com/astral-sh/ruff-pre-commit\n    rev: v0.6.0\n    hooks:\n      - id: ruff\n")
	r, _ = Scan(root)
	if g := guardsOf(r)["ruff check ."]; g == nil || g.Status != "enforced" {
		t.Errorf("pre-commit.ci runs the hooks on every pull request: %+v", g)
	}
}

func TestGitLabJobsCheckRulesToo(t *testing.T) {
	root := t.TempDir()
	write(t, root, "AGENTS.md", "- Run `go test ./...` before you push.\n")
	write(t, root, ".gitlab-ci.yml", "test:\n  script:\n    - go test -race ./...\n")
	r, _ := Scan(root)
	if g := guardsOf(r)["go test ./..."]; g == nil || g.Status != "enforced" || g.By != ".gitlab-ci.yml#test" {
		t.Errorf("got %+v", g)
	}
}
