package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func rules(r *Report) map[string]*Finding {
	m := map[string]*Finding{}
	for _, f := range r.Findings {
		m[f.Rule] = f
	}
	return m
}

const badWorkflow = `name: release
on:
  pull_request_target:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: someone/thing@v1
      - name: Greet
        run: echo "${{ github.event.pull_request.title }}"
      - name: Tests
        run: pytest -q || true
      - run: |
          python3 - <<'PY'
          print("one")
          print("two")
          PY
  deploy-prod:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - run: ./scripts/deploy.sh
        env:
          TOKEN: ${{ secrets.PROD_TOKEN }}
`

func TestDangerousWorkflowIsCaught(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".github/workflows/release.yml", badWorkflow)
	write(t, root, "scripts/deploy.sh", "#!/bin/sh\n")
	r, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := rules(r)
	for _, want := range []string{"prt-checkout", "script-injection", "check-cannot-fail", "unpinned-action", "no-gate", "embedded-programs", "default-permissions"} {
		if got[want] == nil {
			t.Errorf("expected a %s finding; got %v", want, keys(got))
		}
	}
	w := r.Workflows[0]
	if w.Programs != 1 || w.Depth != 2 {
		t.Errorf("programs %d depth %d, want 1 and 2", w.Programs, w.Depth)
	}
	if j := w.Jobs[1]; len(j.Scripts) != 1 || j.Scripts[0] != "scripts/deploy.sh" || j.Secrets[0] != "PROD_TOKEN" {
		t.Errorf("deploy job: scripts %v secrets %v", j.Scripts, j.Secrets)
	}
	if got["orphan-script"] != nil {
		t.Error("deploy.sh is run by the workflow, it is not an orphan")
	}
}

func TestScanThatIsJudgedLaterIsNotMuted(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".github/workflows/ci.yml", `on: push
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Run gitleaks
        continue-on-error: true
        run: gitleaks detect
      - name: Findings budget
        run: python scripts/findings_budget.py
`)
	r, _ := Scan(root)
	if f := rules(r)["check-cannot-fail"]; f != nil {
		t.Errorf("a scan followed by a budget gate was reported: %s", f.Detail)
	}
}

func TestDeadReferencesInAgentFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "web/ui/core/x.ts", "")
	write(t, root, "web/ui/charts/AGENTS.md", "Read [the base rules](../base/AGENTS.md) first.\nYou must use `web/ui/core/x.ts`.\n")
	write(t, root, "AGENTS.md", "Add `templates/` only when needed. State lives in `connections.json`.\nSee `sibling-repo/docs/guide.md` and `web/ui/gone.ts` and `deploy/.../vault/`.\n")
	r, _ := Scan(root)
	byFile := map[string]*RuleFile{}
	for _, rf := range r.Rules {
		byFile[rf.File] = rf
	}
	if m := byFile["web/ui/charts/AGENTS.md"].Missing; len(m) != 1 || m[0] != "../base/AGENTS.md" {
		t.Errorf("missing %v, want [../base/AGENTS.md]", m)
	}
	top := byFile["AGENTS.md"]
	if len(top.Missing) != 1 || top.Missing[0] != "web/ui/gone.ts" {
		t.Errorf("top missing %v, want only web/ui/gone.ts", top.Missing)
	}
	if !strings.Contains(strings.Join(top.Elsewhere, ","), "sibling-repo/docs/guide.md") {
		t.Errorf("a sibling-repo path should be 'elsewhere', got %v", top.Elsewhere)
	}
	if !top.Auto || top.Imperatives != 0 && top.Imperatives > 2 {
		t.Errorf("auto %v imperatives %d", top.Auto, top.Imperatives)
	}
}

func TestForeignBlockIsNamed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "AGENTS.md", "# Ours\n\n<!-- BEGIN Vendor Toolkit rules -->\nYou MUST call the vendor server.\n<!-- END Vendor Toolkit rules -->\n")
	r, _ := Scan(root)
	f := rules(r)["foreign-block"]
	if f == nil || !strings.Contains(f.Title, "Vendor Toolkit rules") {
		t.Fatalf("foreign block not reported: %+v", f)
	}
}

// Lessons from public repositories: each case below was a false alarm once.
func TestFalseAlarmsStayQuiet(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".gitignore", "/reference/\n*.log\n")
	write(t, root, "docs/guide.md", "See `docs/old/gone.md`. Downloads land in `reference/text/manual.txt`.\nName ADRs like `docs/adr/NNNN-title.md`; skills live in `../name/SKILL.md`.\nChunks: `docs/chunks/00[0-1]-*/`.\n")
	write(t, root, "docs/chunks/000-a/plan.md", "Will create `src/new/thing.go`.\n")
	write(t, root, "docs/chunks/001-b/x.md", "")
	write(t, root, "CHANGELOG.md", "Removed `src/legacy/old.go`.\n")
	write(t, root, ".claude/agents/impl.md", "You must never push to main without review.\nYou must always run the full test suite first.\n")
	write(t, root, ".github/agents/impl.agent.md", "You must never push to main without review.\nYou must always run the full test suite first.\n")
	write(t, root, "tools/.github/actions/builder/action.yml", "runs:\n  using: composite\n  steps: []\n")
	write(t, root, ".github/actions/builder/action.yml", "runs:\n  using: composite\n  steps: []\n")
	write(t, root, ".github/workflows/w.yml", `on:
  pull_request:
  workflow_dispatch:
permissions:
  contents: read
concurrency:
  group: x
  cancel-in-progress: true
jobs:
  soak:
    if: github.event_name == 'workflow_dispatch'
    runs-on: [self-hosted, linux]
    timeout-minutes: 5
    steps:
      - uses: ./tools/.github/actions/builder
  verify:
    name: Verify release candidate
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: ./check.sh "$TOKEN"
        env:
          TOKEN: ${{ secrets.T }}
`)
	r, _ := Scan(root)
	got := rules(r)
	for _, quiet := range []string{"self-hosted-pr", "no-gate", "unused-action"} {
		if f := got[quiet]; f != nil {
			t.Errorf("%s should stay quiet: %s %s", quiet, f.Title, f.Detail)
		}
	}
	var dead []string
	for _, rf := range r.Rules {
		dead = append(dead, rf.Missing...)
	}
	if len(dead) != 1 || dead[0] != "docs/old/gone.md" {
		t.Errorf("only docs/old/gone.md is really gone, got %v", dead)
	}
	n := 0
	for _, f := range r.Findings {
		if f.Rule == "copied-rule" {
			n++
			if !strings.Contains(f.Title, "repeat 2 of the same rules") {
				t.Errorf("copied rules not grouped: %s", f.Title)
			}
		}
	}
	if n != 1 {
		t.Errorf("want one grouped copied-rule finding, got %d", n)
	}
}

// Round two: guards written as aliases, != conditions and step conditions;
// broken YAML; publishing versus deploying.
func TestRoundTwoLessons(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".github/workflows/ci.yml", `on: [push, pull_request]
permissions:
  contents: read
jobs:
  lint:
    if: &not_pr ${{ github.event_name != 'pull_request' }}
    runs-on: [self-hosted, linux]
    timeout-minutes: 5
    steps:
      - run: make lint
  test:
    if: *not_pr
    runs-on: [self-hosted, linux]
    timeout-minutes: 5
    steps:
      - run: make test
`)
	write(t, root, ".github/workflows/label.yml", `on: [pull_request, pull_request_target]
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - if: github.event_name == 'pull_request'
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
`)
	write(t, root, ".github/workflows/broken.yml", "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          python - <<'PY'\nimport sys\nPY\n")
	write(t, root, ".github/workflows/release.yml", `on:
  push:
    tags: ['v*']
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: npm publish
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM }}
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: kubectl apply -f k8s/
        env:
          KUBECONFIG_DATA: ${{ secrets.KUBE }}
`)
	r, _ := Scan(root)
	sev := map[string][]string{}
	for _, f := range r.Findings {
		sev[f.Rule] = append(sev[f.Rule], f.Sev+":"+f.File)
	}
	if s := sev["self-hosted-pr"]; len(s) > 0 {
		t.Errorf("jobs guarded by an aliased != pull_request condition were reported: %v", s)
	}
	if s := sev["prt-checkout"]; len(s) > 0 {
		t.Errorf("a checkout limited to pull_request by a step condition was reported: %v", s)
	}
	if s := sev["workflow-unreadable"]; len(s) != 1 || !strings.HasPrefix(s[0], "high:") {
		t.Errorf("broken YAML should be one high finding, got %v", s)
	}
	gates := strings.Join(sev["no-gate"], " ")
	if !strings.Contains(gates, "medium:.github/workflows/release.yml") || !strings.Contains(gates, "low:.github/workflows/release.yml") {
		t.Errorf("want medium for kubectl apply and low for npm publish, got %v", sev["no-gate"])
	}
}

func keys(m map[string]*Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRoundThreeLessons(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".github/workflows/ops.yml", `on:
  workflow_dispatch:
    inputs:
      level:
        type: choice
        options: [critical, warning, verbose]
      target:
        type: choice
        options: [staging, production, sandbox]
permissions:
  contents: read
jobs:
  run:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: ./scan.sh
        env:
          LEVEL: ${{ inputs.level }}
      - if: inputs.target == 'staging'
        run: echo staging
      - name: Merge to main
        continue-on-error: true
        run: git checkout main && git push origin main
      - name: Run tests
        continue-on-error: true
        run: echo testing
`)
	write(t, root, ".github/workflows/copilot-setup-steps.yml", "on: workflow_call\njobs:\n  copilot-setup-steps:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo ok\n")
	write(t, root, ".github/workflows/bot.yml", `on: pull_request_target
permissions:
  contents: read
jobs:
  approve:
    if: github.event.pull_request.user.login == 'renovate[bot]'
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.head_ref }}
`)
	write(t, root, "scan.sh", "echo scan\n")
	write(t, root, ".claude_backup_20260101/skills/x/SKILL.md", "See docs/gone-one.md and docs/gone-two.md.\n")
	write(t, root, ".claude/templates/t.md", "Put it in examples/[category]_[name].md or docs/file1.md.\n")
	write(t, root, "docs/real.md", "x\n")
	r, _ := Scan(root)
	got := map[string][]string{}
	for _, f := range r.Findings {
		got[f.Rule] = append(got[f.Rule], f.File+" "+f.Title+" "+f.Detail)
	}
	dm := strings.Join(got["dead-mode"], " | ")
	if strings.Contains(dm, "\"level\"") {
		t.Errorf("an input handed on to env was called dead: %v", dm)
	}
	if !strings.Contains(dm, "\"target\"") {
		t.Errorf("compared-only choices that nothing reads should be dead: %v", got["dead-mode"])
	}
	cc := strings.Join(got["check-cannot-fail"], " | ")
	if strings.Contains(cc, "Merge to main") || !strings.Contains(cc, "Run tests") {
		t.Errorf("git checkout is not a check, a test step is: %v", cc)
	}
	if s := got["uncalled-workflow"]; len(s) > 0 {
		t.Errorf("copilot-setup-steps is called by Copilot: %v", s)
	}
	if s := got["prt-checkout"]; len(s) > 0 {
		t.Errorf("a job only for a bot author's pull requests was reported: %v", s)
	}
	if s := got["dead-reference"]; len(s) > 0 {
		t.Errorf("backups and templates are not live rules: %v", s)
	}
}

func TestCheckWordsAreWords(t *testing.T) {
	for _, c := range []struct {
		s    Step
		want bool
	}{
		{Step{Name: "Verify provenance attestation landed"}, false},
		{Step{Name: "Enable SSH", Uses: "org/test-infra/.github/actions/setup-ssh@main"}, false},
		{Step{Name: "Run unit-tests"}, true},
		{Step{Name: "Download the flaky test lists"}, false},
		{Step{Name: "x", Uses: "aquasecurity/trivy-action@v1"}, true},
	} {
		if got := isCheck(&c.s); got != c.want {
			t.Errorf("isCheck(%q %q) = %v, want %v", c.s.Name, c.s.Uses, got, c.want)
		}
	}
	if !passedOn("runs-on: ${{ fromJSON(inputs.runner) }}", "runner") || !passedOn("runs-on: ${{ inputs['runs-on'] || 'ubuntu-latest' }}", "runs-on") {
		t.Error("fromJSON(inputs.x) hands the input on")
	}
}

func TestFindingsKnowTheirJobs(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".github/workflows/ci.yml", "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo a\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo b\n  c:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo c\n  d:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo d\n")
	r, _ := Scan(root)
	for _, f := range r.Findings {
		if f.Rule == "no-timeout" {
			want := ".github/workflows/ci.yml#a .github/workflows/ci.yml#b .github/workflows/ci.yml#d"
			if got := strings.Join(f.Where, " "); got != want {
				t.Errorf("no-timeout where = %q, want %q", got, want)
			}
			return
		}
	}
	t.Error("no-timeout was not reported")
}

func TestSingularTitles(t *testing.T) {
	for in, want := range map[string]string{
		"1 programs written inside the YAML (1 lines)":    "1 program written inside the YAML (1 line)",
		"1 documents point to 1 paths that do not exist":  "1 document points to 1 path that does not exist",
		"11 programs written inside the YAML (21 lines)":  "11 programs written inside the YAML (21 lines)",
		"1 of 11 paths this file points to do not exist":  "1 of 11 paths this file points to do not exist",
		"1 checks are not allowed to fail":                "1 check is not allowed to fail",
		"Manual inputs are pasted into shell in 2 places": "Manual inputs are pasted into shell in 2 places",
	} {
		if got := singular(in); got != want {
			t.Errorf("singular(%q) = %q, want %q", in, got, want)
		}
	}
}
