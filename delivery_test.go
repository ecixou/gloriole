package main

import (
	"strings"
	"testing"
)

const delWorkflow = `name: release
on: push
permissions: {contents: read}
jobs:
  image:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: docker build -f deploy/app.Dockerfile -t app .
      - run: docker build -f deploy/gone.Dockerfile .
      - run: docker compose -f compose.prod.yml config
      - run: helm upgrade --install app ./charts/app
      - run: helm install redis bitnami/redis
`

const delApp = `FROM golang:1.26 AS build
RUN curl -fsSL https://get.example.com/install.sh | sh
ENV API_TOKEN=s3cr3t-value-123 NEXT_PUBLIC_TOKEN=public
ARG GITHUB_TOKEN
RUN <<EOF
FROM this is python, not a stage
EOF
COPY . .
FROM alpine
ADD https://example.com/tool.tgz /tool.tgz
`

const delDev = `FROM node
USER root
COPY . .
`

const delCompose = `services:
  web:
    image: nginx
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      DB_PASSWORD: hunter2-hunter2
      OTHER_PASSWORD: changeme
  api:
    build:
      context: .
      dockerfile: deploy/missing.Dockerfile
`

func TestDeliveryLayer(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".github/workflows/release.yml", delWorkflow)
	write(t, root, "deploy/app.Dockerfile", delApp)
	write(t, root, "dev/Dockerfile.dev", delDev)
	write(t, root, "compose.prod.yml", delCompose)
	write(t, root, "charts/app/Chart.yaml", "apiVersion: v2\nname: app\nversion: 0.1.0\n")
	write(t, root, "charts/app/templates/pod.yaml", "spec:\n  hostNetwork: true\n")
	r, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	d := map[string]*Delivery{}
	for _, x := range r.Delivery {
		d[x.File] = x
	}
	app := d["deploy/app.Dockerfile"]
	if app == nil || app.Stages != 2 || app.User != "" {
		t.Fatalf("app Dockerfile: %+v (a heredoc line is not a FROM)", app)
	}
	if !has(app.UsedBy, ".github/workflows/release.yml#image") {
		t.Errorf("docker build -f was not linked: %v", app.UsedBy)
	}
	if c := d["compose.prod.yml"]; c == nil || len(c.UsedBy) != 1 || !has(c.Services, "web") {
		t.Errorf("compose: %+v", c)
	}
	if c := d["charts/app/Chart.yaml"]; c == nil || c.Name != "app" || len(c.UsedBy) != 1 {
		t.Errorf("chart: %+v", c)
	}
	if x := d["dev/Dockerfile.dev"]; x == nil || len(x.UsedBy) > 0 {
		t.Errorf("dev image: %+v", x)
	}

	m := rules(r)
	want := map[string]string{
		"secret-in-image":       "API_TOKEN",
		"curl-sh-image":         "app.Dockerfile:2",
		"secret-build-arg":      "GITHUB_TOKEN",
		"add-url":               "app.Dockerfile:10",
		"runs-as-root":          "deploy/app.Dockerfile",
		"no-dockerignore":       "deploy/app.Dockerfile",
		"privileged":            "web",
		"docker-sock":           "web",
		"host-network":          "charts/app/templates/pod.yaml",
		"secret-in-compose":     "DB_PASSWORD",
		"floating-image":        "nginx",
		"missing-delivery-file": "deploy/gone.Dockerfile",
	}
	for rule, s := range want {
		f := m[rule]
		if f == nil {
			t.Errorf("%s not found", rule)
			continue
		}
		if !strings.Contains(f.Detail, s) {
			t.Errorf("%s: want %q in %q", rule, s, f.Detail)
		}
	}
	if f := m["secret-in-image"]; f != nil && strings.Contains(f.Detail, "NEXT_PUBLIC") {
		t.Error("a public build variable is not a secret")
	}
	if f := m["secret-in-compose"]; f != nil && strings.Contains(f.Detail, "OTHER_PASSWORD") {
		t.Error("a placeholder value is not a secret")
	}
	if f := m["missing-delivery-file"]; f != nil && (!strings.Contains(f.Detail, "deploy/missing.Dockerfile") || strings.Contains(f.Detail, "redis")) {
		t.Errorf("missing: %s (a Compose build counts, a chart from a Helm repository does not)", f.Detail)
	}
	if f := m["runs-as-root"]; f != nil && strings.Contains(f.Detail, "Dockerfile.dev") {
		t.Error("a dev image that nothing ships is not reported as root")
	}
}

func TestDockerfileOf(t *testing.T) {
	for args, want := range map[string]string{
		"-t app -f build/Dockerfile .":  "build/Dockerfile",
		"--file=x.Dockerfile ctx":       "x.Dockerfile",
		"-t app --push services/api":    "services/api/Dockerfile",
		"--build-arg A=1 -t x:y .":      "Dockerfile",
		"-t app https://github.com/x/y": "",
	} {
		got, _ := dockerfileOf(args)
		if got != want {
			t.Errorf("dockerfileOf(%q) = %q, want %q", args, got, want)
		}
	}
}
