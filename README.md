# Gloriole

**A map of your CI/CD, the scripts it runs and the rules written for AI agents, with what will hang, slow down or break the release. No AI inside.**

Coding agents write a lot of pipeline. Nobody reads it as a whole: a release
workflow longer than the app it ships, Python programs hidden in YAML, a check that can never
fail, an `AGENTS.md` that sends every agent to files deleted months ago. Gloriole
reads the repository and draws it as a map, so you can see where your AI
guardrails are real and where they exist only on paper.

Built by [ECIX](https://ecix.ee/). See also [Nimbai](https://github.com/ecixou/nimbai), the read-only map of AWS and GCP.

![The map of an invented shop's CI: three things to fix first, the release workflow as a job graph, findings on its jobs](docs/images/map.png)

## Start

```
gloriole
```

A page opens in your browser. Give it a folder on this computer or a git address
(`github.com/owner/repo`, `git@host:team/repo.git`) and press **Analyze**. A git
address is cloned read-only into a temporary folder and removed after the scan.
Nothing leaves your computer, and nothing from the repository is run.

![The start page: one field and an Analyze button](docs/images/start.png)

## What it looks at

Not your application code: SAST and DAST tools do that. Gloriole looks at the
path from a commit to production and at the rules that steer the agents who
write it.

| Layer | Examples of what it finds |
|---|---|
| **On paper only** | an agent file says "run the tests", "never commit secrets" or "keep it formatted", and no CI job that runs on every change does it |
| **Dangerous** | `pull_request_target` that checks out and runs contributors' code; PR titles pasted into shell; pull request workflows with write tokens; deploys to clusters with secrets and no environment gate; `curl \| sh`; third-party actions pinned by tag; checks that are not allowed to fail; secrets written into images and Compose files; the Docker socket handed to a container |
| **Slows the build** | six jobs in a row, each waiting for a runner; no cancel for outdated pull request runs; full-history clones; no dependency cache; jobs with no time limit; dozens of jobs queued on one self-hosted label |
| **Hanging** | YAML that GitHub cannot parse, so its checks silently never run; a GitLab include that is not there; agent rules pointing at files that are gone; a Dockerfile CI builds that does not exist; input choices nothing reads; scripts, actions and reusable workflows nobody calls |
| **Tangled** | workflows thousands of lines long; programs written inside YAML; a workflow used as an operations console with dozens of modes; one set of agent rules copied for five tools; blocks pasted into `AGENTS.md` by other tools |

Each finding says what it is, where it is, why it matters and how to fix it.
**Fix first** picks the three that matter most. **Show on map** opens the
workflow and lights the jobs it is about.

![A pull request workflow with one job selected: its findings, runner, gate, secrets and steps](docs/images/job.png)

## Are the AI guardrails real?

Agent files give orders: run the tests, run the linter, never commit secrets,
check types, use conventional commits. Gloriole reads those orders, opens what CI
actually runs (package.json scripts, Makefiles, Justfiles, Taskfiles,
pre-commit hooks, tox and nox, local actions) and tells you, for each one,
whether a job that runs on every change checks it, runs it without being able to
fail, runs it somewhere it cannot see (Buildkite, Jenkins, an external reusable
workflow), or nowhere at all. A rule nothing checks holds only while an agent
remembers it.

The Rules tab shows that table, every file written for agents and people, which
ones agents load on every task, how many orders they give, and which paths in
them are dead.

![The Rules tab in the day theme: agent rules against CI, one on paper only, one that runs but cannot fail, one checked](docs/images/rules-day.png)

## Delivery

Dockerfiles, Compose files and Helm charts get a map of their own: the CI jobs on
the left, what they build and deploy on the right, and the files nothing in CI
builds. Findings cover what ships: images that run as root or take a moving tag,
`curl | sh` and `ADD` from the network in image builds, secrets in `ENV` and
in Compose files, privileged containers and paths CI names that do not exist.

![The Delivery view: the image job builds the Dockerfile, the Compose file is not used by CI, the Dockerfile's details and findings below](docs/images/delivery.png)

## History

Every scan leaves a small snapshot in your user cache, one file per repository,
named after its origin address so every clone shares it. The map shows the trend
and marks what is new and what was fixed since the last different scan. Each
finding has a stable id, the same one SARIF carries. `-history FILE` keeps the
history elsewhere (a CI cache, for example); `-no-history` turns it off.

![Findings filtered to the three new since the last scan, with the one fixed below](docs/images/history.png)

## In CI

The same scan runs without a browser. It writes the map as one HTML file you can
keep as an artifact, SARIF for code scanning, and fails the build when you ask it to:

```
gloriole . -o gloriole.html -sarif gloriole.sarif -fail-on high
```

`-fail-on high|medium|low` exits with code 2 when a finding is at least that
severe. `-json` writes the raw result.

## Why no AI

A tool that checks AI-written pipelines with another model gives you a second
opinion from the same kind of author. Gloriole's rules are plain code: the same
repository always gives the same answer, it runs offline in seconds, and your
code goes nowhere. It was tuned on several hundred public repositories that keep
`CLAUDE.md`, `AGENTS.md`, `.cursorrules` or Copilot instructions next to their CI.

How often it is right is measured, not claimed: [testdata/precision.tsv](testdata/precision.tsv)
holds findings from public repositories, pinned to a commit and labelled right or
wrong by a person. `gloriole precision testdata/precision.tsv` fetches them,
scans them again and prints, per rule, how many right ones are still found and
how many wrong ones are still reported. On the current set of 112 labels, all 99 findings labelled right are found and 2 of the 13 labelled wrong are still reported.

## Install

Download the archive for your system from
[Releases](https://github.com/ecixou/gloriole/releases), check it against
`SHA256SUMS` and put `gloriole` on your `PATH`. One static binary, no
dependencies; `git` is needed only to read remote addresses.

Or build it: `go install github.com/ecixou/gloriole@latest` (Go 1.26).

## Today and next

Reads GitHub Actions, Gitea Actions and Forgejo Actions workflows, GitLab CI
(`.gitlab-ci.yml` with its local includes, `extends`, anchors and
`!reference`, drawn by stage), local composite actions, the scripts they call,
Dockerfiles, Compose files and Helm charts, and agent and documentation files
(`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules`,
Copilot instructions, `.claude/`, skills).

Next: Bitbucket Pipelines and Woodpecker; reading CI configuration kept in other
repositories.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
