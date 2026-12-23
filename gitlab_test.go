package main

import (
	"strings"
	"testing"
)

const glMain = `include:
  - local: ci/build.yml
  - local: ci/gone.yml
  - project: someone/ci-templates
    file: /deploy.yml
  - component: $CI_SERVER_FQDN/acme/scan/scan@main
  - component: $CI_SERVER_FQDN/acme/lint/lint@0123abcd
  - component: $CI_SERVER_FQDN/components/sast/sast@3.4.0
  - template: Jobs/SAST.gitlab-ci.yml

stages: [build, test, deploy]

variables:
  TARGET:
    value: staging
    options: [staging, production, legacy-cluster]
    description: where to deploy

default:
  before_script:
    - echo setting up

.tests: &tests
  stage: test
  allow_failure: true
  script:
    - echo one
    - echo two
    - echo three
    - echo four
    - echo five
    - pytest -q

unit:
  <<: *tests

integration:
  extends: .tests

lint:
  stage: test
  needs: []
  script:
    - ruff check .

deploy-prod:
  stage: deploy
  tags: [prod-runner]
  script:
    - kubectl apply -f k8s/ --token "$KUBE_TOKEN"
    - echo "$TARGET"
`

const glBuild = `build:
  stage: build
  tags: [saas-linux-small-amd64]
  script:
    - !reference [.shared, script]
.shared:
  script:
    - make build
`

func TestGitLabPipelineIsOneMap(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".gitlab-ci.yml", glMain)
	write(t, root, "ci/build.yml", glBuild)
	r, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	var w *Workflow
	for _, x := range r.Workflows {
		if x.Kind == "gitlab" {
			w = x
		}
	}
	if w == nil {
		t.Fatal("no GitLab pipeline read")
	}
	if len(w.Files) != 2 {
		t.Errorf("files = %v, want the main file and ci/build.yml", w.Files)
	}
	jobs := map[string]*Job{}
	for _, j := range w.Jobs {
		jobs[j.ID] = j
	}
	for _, id := range []string{"build", "unit", "integration", "lint", "deploy-prod"} {
		if jobs[id] == nil {
			t.Fatalf("job %s missing; have %v", id, w.Jobs)
		}
	}
	if jobs[".tests"] != nil || jobs[".shared"] != nil {
		t.Error("hidden templates are not jobs")
	}
	if jobs["build"].File != "ci/build.yml" {
		t.Errorf("build lives in %q", jobs["build"].File)
	}
	if s := jobs["build"].Steps; len(s) == 0 || !strings.Contains(s[len(s)-1].run, "make build") {
		t.Error("!reference was not followed")
	}
	if !has(jobs["unit"].Wait, "build") || len(jobs["lint"].Wait) > 0 {
		t.Errorf("stage waits: unit %v, lint %v", jobs["unit"].Wait, jobs["lint"].Wait)
	}
	if jobs["lint"].Level != 0 || jobs["deploy-prod"].Level != 2 {
		t.Errorf("columns: lint %d, deploy %d", jobs["lint"].Level, jobs["deploy-prod"].Level)
	}
	if !has(jobs["deploy-prod"].Secrets, "KUBE_TOKEN") {
		t.Errorf("secrets = %v", jobs["deploy-prod"].Secrets)
	}
	if len(w.Inputs) != 1 || w.Inputs[0].Name != "TARGET" {
		t.Errorf("inputs = %v", w.Inputs)
	}

	m := rules(r)
	if f := m["include-missing"]; f == nil || !strings.Contains(f.Detail, "ci/gone.yml") {
		t.Error("a missing local include stops the whole pipeline and must be reported")
	}
	if f := m["unpinned-include"]; f == nil || !strings.Contains(f.Detail, "someone/ci-templates@default branch") || !strings.Contains(f.Detail, "acme/scan/scan@main") {
		t.Errorf("unpinned includes: %+v", f)
	} else if strings.Contains(f.Detail, "lint@") || strings.Contains(f.Detail, "sast") || strings.Contains(f.Detail, "SAST") {
		t.Errorf("a short SHA, GitLab's own components and templates are fine: %s", f.Detail)
	}
	if f := m["check-cannot-fail"]; f == nil || !strings.Contains(f.Detail, "unit") {
		t.Errorf("allow_failure on a test job: %+v", f)
	}
	if f := m["no-gate"]; f == nil || !strings.Contains(f.Detail, "deploy-prod") || !strings.Contains(f.Detail, "protected") {
		t.Errorf("deploy without environment: %+v", f)
	}
	if f := m["copied-shell"]; f != nil {
		t.Errorf("one template shared by extends and an anchor is not a copy: %s", f.Detail)
	}
	if m["dead-mode"] != nil && strings.Contains(m["dead-mode"].Title, "TARGET") {
		t.Error("TARGET is handed on as $TARGET, so all its choices are used")
	}
	for _, f := range r.Findings {
		if f.Rule == "default-permissions" || f.Rule == "no-timeout" || f.Rule == "runner-hotspot" {
			t.Errorf("%s is a GitHub rule or a hosted runner: %s", f.Rule, f.Title)
		}
	}
}

func TestBrokenGitLabFileIsHigh(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".gitlab-ci.yml", "build:\n  script:\n    - echo\n  bad: [\n")
	r, _ := Scan(root)
	if f := rules(r)["workflow-unreadable"]; f == nil || f.Sev != "high" || !strings.Contains(f.Title, "GitLab") {
		t.Errorf("got %+v", f)
	}
}

func TestGiteaAndForgejoWorkflowsAreRead(t *testing.T) {
	root := t.TempDir()
	wf := "on: [push]\njobs:\n  a:\n    runs-on: docker\n    steps:\n      - run: make test\n"
	write(t, root, ".gitea/workflows/ci.yml", wf)
	write(t, root, ".forgejo/workflows/ci.yaml", wf)
	write(t, root, ".gitea/workflows/sub/ignored.yml", wf)
	r, _ := Scan(root)
	kinds := map[string]bool{}
	for _, w := range r.Workflows {
		kinds[w.Kind] = true
	}
	if len(r.Workflows) != 2 || !kinds["gitea"] || !kinds["forgejo"] {
		t.Errorf("workflows: %d, kinds %v", len(r.Workflows), kinds)
	}
	if rules(r)["default-permissions"] != nil {
		t.Error("token permissions are a GitHub setting")
	}
}
