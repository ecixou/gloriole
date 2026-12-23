package main

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

var (
	reUntrusted = regexp.MustCompile(`\$\{\{\s*(github\.event\.(?:pull_request\.(?:title|body|head\.ref|head\.label)|issue\.(?:title|body)|comment\.body|review\.body|review_comment\.body|head_commit\.(?:message|author\.name|author\.email)|commits|pages|workflow_run\.(?:head_branch|display_title))|github\.head_ref)[^}]*\}\}`)
	reInputRun  = regexp.MustCompile(`\$\{\{\s*(?:github\.event\.)?inputs\.[\w-]+\s*\}\}`)
	rePipeSh    = regexp.MustCompile(`(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba)?sh\b`)
	reMuted     = regexp.MustCompile(`(pytest|go test|npm (run )?test|yarn test|pnpm test|trivy|gitleaks|semgrep|ruff|eslint|mypy|tflint|checkov|kubescape|bandit|gosec|govulncheck)[^\n]*\|\|\s*(true|:)\s*$`)
	reCheckName = regexp.MustCompile(`(?i)\b(tests?|testing|pytest|e2e|lint\w*|scan|scanner|trivy|gitleaks|semgrep|security|audit|vuln\w*|checks?)\b`)
	reCheckCmd  = regexp.MustCompile(`(?i)\b(pytest|go (test|vet)|(npm|pnpm|yarn)( run)? (test|lint)|trivy|gitleaks|semgrep|ruff|eslint|mypy|tflint|checkov|kubescape|bandit|gosec|govulncheck|shellcheck|hadolint|actionlint|cargo (test|clippy)|make (test|lint|check))\b`)
	reCheckout  = regexp.MustCompile(`(?i)check[- ]?out`)
	// Runs that measure (test durations, benchmarks) rather than judge.
	reMeasure = regexp.MustCompile(`(?i)duration|benchmark|perf[-_ ]?baseline`)
	// Steps around a check that prepare, clean up or look, not judge.
	reNotCheck = regexp.MustCompile(`(?i)^\W*(pre-?download|download|diagnos\w*|clean\w*|install\w*|set ?up|cache|prepare|collect|restore|fetch|print|show|list|debug|enable|disable|wait\w*|warm\w*|upload\w*|save)\b`)
	reDeploy   = regexp.MustCompile(`(?i)(deploy|release|publish|activate|promote|prod)`)
	reSHA      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// A later step that judges the results (a findings budget, a SARIF
	// upload that gates merges) makes an earlier non-failing scan legitimate.
	reGate = regexp.MustCompile(`(?i)(budget|gate|aggregate|sarif|threshold)`)
	// Steps that report results rather than judge them, and checks marked
	// as advisory on purpose: non-failing is their job.
	reReportStep = regexp.MustCompile(`(?i)^\s*(post|comment|upload|report|notify|summar|publish|send|annotate)|advisory|report[- ]only|informational|non-blocking|github-script|upload-artifact`)
)

// plural picks the word for n.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func list(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" and %d more", len(xs)-n)
}

func has(xs []string, s ...string) bool {
	for _, x := range xs {
		for _, y := range s {
			if x == y {
				return true
			}
		}
	}
	return false
}

func checkWorkflows(rep *Report, rp *repo) []*Finding {
	var out []*Finding
	add := func(f *Finding) { out = append(out, f) }
	runnerJobs := map[string][]string{}
	blocks := map[string][]string{} // normalised run block -> places
	unpinnedAll := map[string][]string{}

	for _, w := range rep.Workflows {
		prTrig := has(w.Triggers, "pull_request", "pull_request_target")
		onlyPR := len(w.Triggers) > 0
		for _, t := range w.Triggers {
			if t != "pull_request" && t != "pull_request_target" && t != "merge_group" {
				onlyPR = false
			}
		}

		// ---- tangle: the workflow has become a program of its own
		size, sizeFile, what := w.Lines, w.File, "Workflow"
		if w.Kind == "gitlab" {
			// A pipeline split over included files is the cure, not the
			// disease: judge the biggest single file.
			size, sizeFile, what = w.biggest, w.biggestFile, "Pipeline file"
		}
		switch {
		case size > 1500:
			add(&Finding{Sev: "high", Layer: "tangle", Rule: "workflow-size", Title: fmt.Sprintf("%s is %d lines long", what, size), File: sizeFile,
				Detail: fmt.Sprintf("%d jobs, %d lines of shell written into the YAML, %d embedded programs. Nobody reviews a file this size as a whole, people or agents.", len(w.Jobs), w.InlineLines, w.Programs),
				Fix:    "Split by purpose (build, release, operations) into separate workflows and move logic into scripts that have tests. Keep the workflow a short list of calls."})
		case size > 600 || w.Kind != "gitlab" && w.InlineLines > 300:
			add(&Finding{Sev: "medium", Layer: "tangle", Rule: "workflow-size", Title: fmt.Sprintf("%s is %d lines long", what, size), File: sizeFile,
				Detail: fmt.Sprintf("%d jobs, %d lines of inline shell.", len(w.Jobs), w.InlineLines),
				Fix:    "Move logic into scripts under scripts/ or a composite action; keep the workflow to triggers, jobs and calls."})
		}
		if w.Programs > 0 {
			langs := map[string]int{}
			lines := 0
			for _, j := range w.Jobs {
				for _, s := range j.Steps {
					for _, p := range s.Programs {
						l, n, _ := strings.Cut(p, ":")
						langs[l]++
						var k int
						fmt.Sscan(n, &k)
						lines += k
					}
				}
			}
			var parts []string
			for l, n := range langs {
				parts = append(parts, fmt.Sprintf("%s ×%d", l, n))
			}
			sort.Strings(parts)
			sev := "low"
			if w.Programs >= 5 || lines >= 100 {
				sev = "medium"
			}
			add(&Finding{Sev: sev, Layer: "tangle", Rule: "embedded-programs", Title: fmt.Sprintf("%d programs written inside the YAML (%d lines)", w.Programs, lines), File: w.File,
				Detail: strings.Join(parts, ", ") + ". They cannot be linted, tested or run locally, and every copy drifts on its own.",
				Fix:    "Move each one into a file next to the code it serves, give it a test, and call it from the step."})
		}
		if len(w.Inputs) > 0 {
			opts := 0
			var big *Input
			for _, in := range w.Inputs {
				opts += len(in.Options)
				if big == nil || len(in.Options) > len(big.Options) {
					big = in
				}
			}
			if len(w.Inputs) > 10 || opts > 15 {
				sev := "medium"
				if opts > 30 {
					sev = "high"
				}
				add(&Finding{Sev: sev, Layer: "tangle", Rule: "ops-console", Title: fmt.Sprintf("Workflow is used as an operations console: %d inputs, %d modes", len(w.Inputs), opts), File: w.File, Line: big.Line,
					Detail: fmt.Sprintf("The input %q alone has %d choices. Each mode is another program path through one file, run by hand against live systems.", big.Name, len(big.Options)),
					Fix:    "Give each operation its own small workflow or a CLI with tests; keep the release workflow for releasing."})
			}
			// Modes that nothing ever looks at.
			for _, in := range w.Inputs {
				// An input handed on as it is (to an env, a with: or a command)
				// uses every choice; only choices that are compared can be dead.
				if passedOn(w.text, in.Name) || w.Kind == "gitlab" && glPassedOn(w.text, in.Name) {
					continue
				}
				var dead []string
				for _, o := range in.Options {
					if len(o) < 4 {
						continue
					}
					if rp.tokens[o] <= 1 {
						dead = append(dead, o)
					}
				}
				if len(dead) > 0 {
					add(&Finding{Sev: "low", Layer: "hanging", Rule: "dead-mode", Title: fmt.Sprintf("%d choices of input %q are never read", len(dead), in.Name), File: w.File, Line: in.Line,
						Detail: "Not mentioned anywhere else in the repository: " + list(dead, 8) + ".",
						Fix:    "Remove these choices, or wire them to the step that should handle them."})
				}
			}
		}
		if len(w.Concurrency) > 300 {
			add(&Finding{Sev: "medium", Layer: "tangle", Rule: "long-expression", Title: fmt.Sprintf("Concurrency group is a %d-character expression", len(w.Concurrency)), File: w.File,
				Detail: "Which runs block each other is decided by one unreadable line. A mistake here silently runs two releases at once or queues everything.",
				Fix:    "Compute the group in a first job with a tested script, or split the workflow so each part has a plain group name."})
		}

		// ---- danger: workflow level
		if strings.Contains(w.text, "toJSON(secrets)") || strings.Contains(w.text, "toJson(secrets)") {
			add(&Finding{Sev: "high", Layer: "danger", Rule: "all-secrets", Title: "All secrets are serialised into one value", File: w.File,
				Detail: "toJSON(secrets) hands every repository secret to whatever reads it.", Fix: "Pass only the secrets this step needs, by name."})
		}
		if w.Perms == "write-all" {
			add(&Finding{Sev: "high", Layer: "danger", Rule: "write-all", Title: "Token has write access to everything", File: w.File,
				Fix: "Set permissions: per job, starting from contents: read, and add only what each job needs."})
		}
		if prTrig && w.PermsSet {
			if risky := riskyWrites(w.Perms); len(risky) > 0 {
				add(&Finding{Sev: "medium", Layer: "danger", Rule: "pr-write", Title: "Pull request workflow can write: " + strings.Join(risky, ", "), File: w.File,
					Detail: "Code from the pull request runs with a token that can change the repository, its releases or its cloud identity.",
					Fix:    "Keep pull request runs read-only; move writes into a workflow that runs after merge."})
			}
		}
		allJobsSet := true
		for _, j := range w.Jobs {
			if !j.PermsSet && j.Uses == "" {
				allJobsSet = false
			}
		}
		if w.Kind == "github" && !w.PermsSet && !allJobsSet {
			add(&Finding{Sev: "low", Layer: "danger", Rule: "default-permissions", Title: "Token permissions are not set", File: w.File,
				Detail: "The token gets the repository default, which on older repositories is write to everything.",
				Fix:    "Add permissions: contents: read at the top and widen per job."})
		}

		unpinned := map[string]bool{}
		var deployNoGate, publishNoGate, noTimeout []string
		var fullClone, noCache []string
		var inputsInShell, muted, mutedJobs, pipeSh []string
		at := func(jobs []string) []string {
			var out []string
			seen := map[string]bool{}
			for _, j := range jobs {
				j, _, _ = strings.Cut(j, ":")
				if !seen[j] {
					seen[j] = true
					out = append(out, w.File+"#"+j)
				}
			}
			return out
		}

		for _, j := range w.Jobs {
			if j.RunsOn != "" && !strings.Contains(j.RunsOn, "${{") && !githubHosted(j.RunsOn) && !gitlabHosted(j.RunsOn) && !rePoolRunner.MatchString(j.RunsOn) {
				runnerJobs[j.RunsOn] = append(runnerJobs[j.RunsOn], w.File+"#"+j.ID)
			}
			if strings.Contains(j.RunsOn, "self-hosted") && prTrig && !closedToPRs(j.If) {
				add(&Finding{Sev: "medium", Layer: "danger", Rule: "self-hosted-pr", Title: "Pull request code runs on a self-hosted runner", File: w.fileOf(j), Line: j.Line, Job: j.ID,
					Detail: "Code from a pull request executes on your own machine, next to whatever else that machine can reach.",
					Fix:    "Run pull request jobs on hosted runners, or on ephemeral self-hosted runners with no access to production."})
			}
			if j.Perms == "write-all" {
				add(&Finding{Sev: "high", Layer: "danger", Rule: "write-all", Title: "Job token has write access to everything", File: w.fileOf(j), Line: j.Line, Job: j.ID,
					Fix: "List only the permissions this job needs."})
			}
			name := j.ID + " " + j.Name
			if !onlyPR && j.Uses == "" && j.Env == "" && len(j.Secrets) > 0 {
				switch shipKind(j, name) {
				case "infra":
					deployNoGate = append(deployNoGate, j.ID)
				case "artifact":
					publishNoGate = append(publishNoGate, j.ID)
				}
			}
			if !j.Timeout && j.Uses == "" && w.Kind != "gitlab" {
				noTimeout = append(noTimeout, j.ID)
			}
			if strings.Contains(j.raw, "secrets: inherit") {
				add(&Finding{Sev: "low", Layer: "danger", Rule: "secrets-inherit", Title: "Called workflow inherits every secret", File: w.fileOf(j), Line: j.Line, Job: j.ID,
					Fix: "Pass the secrets it needs by name."})
			}
			for si, s := range j.Steps {
				gatedLater := false
				for _, t := range j.Steps[si+1:] {
					if reGate.MatchString(t.Name + " " + t.Uses + " " + t.run) {
						gatedLater = true
						break
					}
				}
				if s.Uses != "" && !localUses(s.Uses) && !strings.HasPrefix(s.Uses, "docker://") {
					owner, ref, _ := strings.Cut(s.Uses, "@")
					org, _, _ := strings.Cut(owner, "/")
					if org != "actions" && org != "github" && !reSHA.MatchString(ref) {
						unpinned[s.Uses] = true
					}
					if strings.HasPrefix(s.Uses, "actions/checkout") {
						if fd := mget(s.with, "fetch-depth"); fd != nil && fd.Value == "0" {
							fullClone = append(fullClone, j.ID)
						}
						if ref := mget(s.with, "ref"); ref != nil && has(w.Triggers, "pull_request_target") && !onlyOnPullRequest(s.If) && !onlyOnPullRequest(j.If) && !botAuthor(j.If) && !botAuthor(s.If) && (strings.Contains(ref.Value, "pull_request.head") || strings.Contains(ref.Value, "head_ref")) {
							add(&Finding{Sev: "high", Layer: "danger", Rule: "prt-checkout", Title: "pull_request_target checks out the pull request's code", File: w.fileOf(j), Line: s.Line, Job: j.ID,
								Detail: "This trigger runs with secrets and a write token. Checking out the contributor's code and running it gives them both.",
								Fix:    "Use pull_request for anything that builds or runs the contributor's code."})
						}
					}
					if (strings.HasPrefix(s.Uses, "actions/setup-node") || strings.HasPrefix(s.Uses, "actions/setup-python")) && mget(s.with, "cache") == nil {
						noCache = append(noCache, j.ID)
					}
				}
				if s.COE && !gatedLater && !reReportStep.MatchString(s.Name+" "+s.Uses) && !reMeasure.MatchString(path.Base(w.File)+" "+s.Name) && isCheck(s) {
					muted = append(muted, stepLabel(s, j))
					mutedJobs = append(mutedJobs, j.ID)
				}
				if s.run == "" {
					continue
				}
				if m := reUntrusted.FindString(s.run); m != "" {
					add(&Finding{Sev: "high", Layer: "danger", Rule: "script-injection", Title: "Text from outside is pasted straight into shell", File: w.fileOf(j), Line: s.Line, Job: j.ID,
						Detail: m + " is written into the script before it runs. A pull request title or branch name can run commands with this job's token and secrets.",
						Fix:    "Put the value in env: and use \"$VAR\" in the script."})
				}
				if reInputRun.MatchString(s.run) {
					inputsInShell = append(inputsInShell, fmt.Sprintf("%s:%d", j.ID, s.Line))
				}
				for _, ln := range strings.Split(s.run, "\n") {
					if !gatedLater && reMuted.MatchString(strings.TrimSpace(ln)) {
						muted = append(muted, stepLabel(s, j))
						mutedJobs = append(mutedJobs, j.ID)
						break
					}
				}
				if rePipeSh.MatchString(s.run) {
					pipeSh = append(pipeSh, fmt.Sprintf("%s:%d", j.ID, s.Line))
				}
				if s.RunLines >= 6 {
					key := normaliseBlock(s.run)
					place := nz(s.src, fmt.Sprintf("%s:%d", w.fileOf(j), s.Line))
					if !has(blocks[key], place) {
						blocks[key] = append(blocks[key], place)
					}
				}
			}
		}
		for u := range unpinned {
			unpinnedAll[u] = append(unpinnedAll[u], w.File)
		}
		if len(deployNoGate) > 0 {
			add(&Finding{Sev: "medium", Layer: "danger", Rule: "no-gate", Title: "Deploys to running systems with no environment gate", File: w.File, Where: at(deployNoGate),
				Detail: list(deployNoGate, 8) + " change servers, clusters or cloud services with secrets and have no environment:, so no reviewer and no protection rule stands between a push and production." + glProtectedNote(w),
				Fix:    "Give these jobs an environment with required reviewers, and keep their secrets in that environment."})
		}
		if len(publishNoGate) > 0 {
			add(&Finding{Sev: "low", Layer: "danger", Rule: "no-gate", Title: "Releases are published with no environment gate", File: w.File, Where: at(publishNoGate),
				Detail: list(publishNoGate, 8) + " publish packages, images or releases with secrets available to anyone who can push the trigger." + glProtectedNote(w),
				Fix:    "Put publishing secrets in an environment, or use trusted publishing (OIDC) where the registry supports it."})
		}
		if len(muted) > 0 {
			add(&Finding{Sev: "medium", Layer: "danger", Rule: "check-cannot-fail", Title: fmt.Sprintf("%d checks are not allowed to fail", len(muted)), File: w.File, Where: at(mutedJobs),
				Detail: list(muted, 6) + ". They run, take time and turn green whatever they find.",
				Fix:    "Let them fail the build, or delete them; a check that cannot fail only slows the pipeline."})
		}
		if len(pipeSh) > 0 {
			add(&Finding{Sev: "medium", Layer: "danger", Rule: "curl-sh", Title: "Downloads are piped straight into a shell", File: w.File, Where: at(pipeSh),
				Detail: list(pipeSh, 6) + ".", Fix: "Download a pinned version, check its checksum, then run it."})
		}
		if len(inputsInShell) > 0 {
			add(&Finding{Sev: "low", Layer: "danger", Rule: "inputs-in-shell", Title: fmt.Sprintf("Manual inputs are pasted into shell in %d %s", len(inputsInShell), plural(len(inputsInShell), "place", "places")), File: w.File, Where: at(inputsInShell),
				Detail: list(inputsInShell, 6) + ". Anyone who can start the workflow can put commands into these fields.",
				Fix:    "Pass inputs through env: and quote them."})
		}

		// ---- slow
		if w.Depth >= 6 {
			add(&Finding{Sev: "low", Layer: "slow", Rule: "long-chain", Title: fmt.Sprintf("%d jobs run one after another", w.Depth), File: w.File,
				Detail: "Each step in the chain waits for a runner, checks out and sets up again before it starts.",
				Fix:    "Merge short jobs that always run together, and let independent ones run in parallel."})
		}
		if prTrig && w.Concurrency == "" {
			add(&Finding{Sev: "low", Layer: "slow", Rule: "no-cancel", Title: "New pushes to a pull request do not cancel the old run", File: w.File,
				Fix: "Add concurrency: group: ${{ github.workflow }}-${{ github.ref }}, cancel-in-progress: true."})
		}
		if len(fullClone) >= 3 {
			add(&Finding{Sev: "low", Layer: "slow", Rule: "full-clone", Title: fmt.Sprintf("Full history is cloned in %d jobs", len(fullClone)), File: w.File, Where: at(fullClone),
				Fix: "Clone full history only in the job that needs it; others can use the default shallow clone."})
		}
		if len(noCache) > 0 {
			add(&Finding{Sev: "low", Layer: "slow", Rule: "no-cache", Title: "Dependencies are installed without a cache", File: w.File, Where: at(noCache),
				Detail: "Jobs: " + list(uniq(noCache), 6) + ".", Fix: "Set cache: on setup-node / setup-python."})
		}
		if len(noTimeout) >= 3 {
			add(&Finding{Sev: "low", Layer: "slow", Rule: "no-timeout", Title: fmt.Sprintf("%d jobs have no time limit", len(noTimeout)), File: w.File, Where: at(noTimeout),
				Detail: "A hung job holds its runner for six hours.", Fix: "Set timeout-minutes on each job."})
		}
	}

	// A custom runner label shared by many jobs: if it is one machine, they queue.
	for label, jobs := range runnerJobs {
		if len(jobs) >= 8 {
			add(&Finding{Sev: "medium", Layer: "slow", Rule: "runner-hotspot", Title: fmt.Sprintf("%d jobs wait for the runner %q", len(jobs), label), File: path.Dir(strings.Split(jobs[0], "#")[0]), Where: jobs,
				Detail: "If that label is one machine, these jobs queue behind each other and behind every release.",
				Fix:    "Run checks that need no private network on hosted runners and keep the private runner for deploys."})
		}
	}
	if len(unpinnedAll) > 0 {
		var xs []string
		files := map[string]bool{}
		for u, ws := range unpinnedAll {
			xs = append(xs, u)
			for _, f := range ws {
				files[f] = true
			}
		}
		sort.Strings(xs)
		var where []string
		for f := range files {
			where = append(where, f)
		}
		sort.Strings(where)
		add(&Finding{Sev: "medium", Layer: "danger", Rule: "unpinned-action", Where: where, Title: fmt.Sprintf("%d third-party actions run by tag, not by commit, in %d workflows", len(xs), len(files)), File: path.Dir(where[0]),
			Detail: list(xs, 8) + ". Whoever controls the tag controls what runs, with that job's secrets.",
			Fix:    "Pin each to a full commit SHA and keep the tag in a comment."})
	}
	// The same shell block copied into several places.
	for _, places := range blocks {
		if len(places) >= 2 {
			file, line, _ := strings.Cut(places[0], ":")
			var ln int
			fmt.Sscan(line, &ln)
			add(&Finding{Sev: "low", Layer: "tangle", Rule: "copied-shell", Title: fmt.Sprintf("The same shell block is copied %d times", len(places)), File: file, Line: ln,
				Detail: list(places, 6) + ".", Fix: "Move it into one script or composite action and call that."})
		}
	}
	for _, a := range rep.Actions {
		if !a.Used {
			add(&Finding{Sev: "low", Layer: "hanging", Rule: "unused-action", Title: "Local action is never used", File: a.Dir + "/action.yml",
				Fix: "Delete it, or call it where its steps are copied."})
		}
	}
	for _, w := range rep.Workflows {
		if len(w.Triggers) == 1 && w.Triggers[0] == "workflow_call" && path.Base(w.File) != "copilot-setup-steps.yml" && !rp.mentionedOutside(path.Base(w.File)+"@", w.File) && !rp.mentionedOutside("/"+w.File, w.File) { // ./.github/... or a templated $/.github/...
			add(&Finding{Sev: "low", Layer: "hanging", Rule: "uncalled-workflow", Title: "Reusable workflow is never called", File: w.File, Fix: "Delete it or call it."})
		}
	}
	return out
}

// riskyWrites picks the write permissions that matter on a pull request.
// security-events, checks, statuses and pull-requests are what scanners and
// reporters need; contents, packages or id-token let the code change things.
func riskyWrites(perms string) []string {
	var out []string
	for _, p := range strings.Split(perms, ", ") {
		k, v, _ := strings.Cut(p, ":")
		if v == "write" && (k == "contents" || k == "actions" || k == "packages" || k == "deployments" || k == "id-token" || k == "pages" || k == "workflows") {
			out = append(out, k)
		}
	}
	return out
}

// closedToPRs reports whether a job condition keeps pull requests from
// forks out: it runs only on other events, or only for same-repo branches.
func closedToPRs(cond string) bool {
	c := strings.ReplaceAll(cond, " ", "")
	if strings.Contains(c, "head.repo.full_name==github.repository") || strings.Contains(c, "head.repo.fork==false") || strings.Contains(c, "!github.event.pull_request.head.repo.fork") {
		return true
	}
	if strings.Contains(c, "event_name!='pull_request'") || strings.Contains(c, `event_name!="pull_request"`) {
		return true
	}
	return strings.Contains(c, "event_name==") && !strings.Contains(c, "pull_request")
}

// botAuthor: the job runs only for pull requests opened by a named bot
// account. The author's login cannot be taken by a fork, unlike github.actor.
func botAuthor(cond string) bool {
	c := strings.ReplaceAll(strings.ReplaceAll(cond, " ", ""), `"`, "'")
	return strings.Contains(c, "pull_request.user.login=='") && strings.Contains(c, "[bot]'") && !strings.Contains(c, "||")
}

// isCheck: a step that judges the code, by its name or by the tool it runs.
// "Check out" and git checkout are not checks.
func isCheck(s *Step) bool {
	name := s.Name
	if s.alias != "" {
		name = s.alias
	}
	if reNotCheck.MatchString(name) {
		return false
	}
	// Only the action's own name counts, not the repository path it sits in.
	action := s.Uses
	if i := strings.LastIndex(action, "/"); i >= 0 {
		action = action[i+1:]
	}
	action, _, _ = strings.Cut(action, "@")
	return reCheckName.MatchString(reCheckout.ReplaceAllString(name+" "+action, "")) || reCheckCmd.MatchString(s.run)
}

// passedOn reports whether a workflow hands an input on unchanged,
// ${{ inputs.x }} or fromJSON(inputs.x), rather than only comparing it with == or !=.
func passedOn(text, name string) bool {
	q := regexp.QuoteMeta(name)
	re := regexp.MustCompile(`inputs(\.` + q + `|\[['"]` + q + `['"]\])\s*([)}]|\|\|)`)
	return re.MatchString(text)
}

// onlyOnPullRequest: a step condition that limits it to the unprivileged
// pull_request event, so it never runs under pull_request_target.
func onlyOnPullRequest(cond string) bool {
	c := strings.ReplaceAll(strings.ReplaceAll(cond, " ", ""), `"`, "'")
	return strings.Contains(c, "event_name=='pull_request'") && !strings.Contains(c, "||")
}

var (
	// Commands and actions that put something somewhere: a release, a
	// registry, a server or a cluster.
	reShipCmd = regexp.MustCompile(`(?i)\b(kubectl\s+(apply|set|rollout|patch|delete)|helm\s+(upgrade|install)|terraform\s+apply|tofu\s+apply|aws\s+(s3\s+(sync|cp)|ecs\s+update-service|lambda\s+update|cloudformation\s+deploy)|gcloud\s+\S+.*\bdeploy|az\s+\S+.*\bdeploy|docker\s+push|gh\s+release\s+(create|upload)|npm\s+publish|pnpm\s+publish|yarn\s+publish|twine\s+upload|cargo\s+publish|gem\s+push|wrangler\s+(deploy|publish)|vercel\s+--prod|netlify\s+deploy|fly(ctl)?\s+deploy|argocd\s+app\s+sync)`)
	reShipUse = regexp.MustCompile(`(?i)(docker/build-push-action|softprops/action-gh-release|ncipollo/release-action|pypa/gh-action-pypi-publish|aws-actions/amazon-ecs-deploy|google-github-actions/deploy|azure/webapps-deploy|cloudflare/wrangler-action|peaceiris/actions-gh-pages|JamesIves/github-pages-deploy-action|actions/deploy-pages|goreleaser/goreleaser-action)`)
	// Copying to or running on a server is a deploy only in a job named so.
	reShipWeak = regexp.MustCompile(`(?i)\b(rsync|scp|ssh)\s|appleboy/(ssh|scp)-action|(deploy|release|publish|promote)[\w.-]*\.(sh|py|ps1)\b|\bmake\s+(deploy|release|publish)`)
	// Changing running systems, as opposed to publishing an artifact.
	reInfra = regexp.MustCompile(`(?i)kubectl|helm\s|terraform|tofu\s|ecs|lambda|cloudformation|gcloud|\baz\s|wrangler|vercel|netlify|fly|argocd|rsync|scp|ssh|webapps-deploy|amazon-ecs-deploy|google-github-actions/deploy|deploy[\w.-]*\.(sh|py)|make\s+deploy`)
)

// shipsSomething reports whether a job puts something into the world: a
// step publishes or deploys unmistakably (terraform apply, docker push, a
// release action), or the job is named deploy/release and copies to a server.
func shipsSomething(j *Job, name string) bool { return shipKind(j, name) != "" }

// shipKind says what a job ships: "infra" when it changes running systems
// (a cluster, a server, cloud services), "artifact" when it publishes a
// package, image or release, "" when it ships nothing.
func shipKind(j *Job, name string) string {
	named := reDeploy.MatchString(name)
	kind := ""
	for _, s := range j.Steps {
		if s.Uses != "" && (reShipUse.MatchString(s.Uses) || named && reShipWeak.MatchString(s.Uses)) {
			if reInfra.MatchString(s.Uses) {
				return "infra"
			}
			kind = "artifact"
		}
		if s.run == "" {
			continue
		}
		for _, ln := range strings.Split(s.run, "\n") {
			if reDryRun.MatchString(ln) {
				continue // release.sh verify, terraform plan, helm upgrade --dry-run
			}
			if reShipCmd.MatchString(ln) || named && reShipWeak.MatchString(ln) {
				if reInfra.MatchString(ln) {
					return "infra"
				}
				kind = "artifact"
			}
		}
	}
	return kind
}

var reDryRun = regexp.MustCompile(`(?i)(\s|--?)(verify|check|dry[-_]?run|validate|lint|test|plan|preview|diff|what-?if)\b`)

func githubHosted(label string) bool {
	for _, p := range []string{"ubuntu-", "windows-", "macos-", "ubuntu", "windows", "macos"} {
		if strings.HasPrefix(label, p) {
			return true
		}
	}
	return false
}

// stepLabel names a step for a list: a GitLab job by its name alone, since
// its script may be written in a shared template far from the job.
func stepLabel(s *Step, j *Job) string {
	if s.alias != "" {
		return s.alias
	}
	return fmt.Sprintf("%s (line %d)", nz(s.Name, j.ID), s.Line)
}

// glProtectedNote: on GitLab, protected variables reach only protected
// branches, which is a gate this file cannot show.
func glProtectedNote(w *Workflow) string {
	if w.Kind != "gitlab" {
		return ""
	}
	return " Unless those variables are marked protected in the project settings, which the pipeline file cannot show."
}

// localUses: an action or workflow in this repository, written ./.github/...
// or through a template as $/.github/...
func localUses(u string) bool {
	return strings.HasPrefix(u, "./") || !strings.Contains(u, "@") && strings.Contains(u, ".github/")
}

// rePoolRunner: hosted runner services whose labels name a pool of fresh
// machines, not one machine that jobs queue for.
var rePoolRunner = regexp.MustCompile(`^(depot|blacksmith|namespace-profile|nscloud|buildjet|ubicloud|warp|runs-on|cirrus|gha-runner-scale-set)[-=/]`)

// gitlabHosted: GitLab.com's own runner fleet, picked by size tags.
func gitlabHosted(tags string) bool {
	for _, t := range strings.Split(tags, ",") {
		if !strings.HasPrefix(t, "saas-") && !strings.HasPrefix(t, "gitlab-org") {
			return false
		}
	}
	return true
}

func normaliseBlock(s string) string {
	var b strings.Builder
	for _, ln := range strings.Split(s, "\n") {
		t := strings.Join(strings.Fields(ln), " ")
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		b.WriteString(t)
		b.WriteByte('\n')
	}
	return b.String()
}

func nz(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func checkRules(rep *Report, rp *repo) []*Finding {
	var out []*Finding
	seen := map[string][]string{}
	var docs []*RuleFile // ordinary documents with dead references
	docDead := 0
	byArea := map[string][]*RuleFile{} // agent files with dead references
	for _, rf := range rep.Rules {
		if len(rf.Missing) > 0 && rf.Auto {
			byArea[area(rf.File)] = append(byArea[area(rf.File)], rf)
		}
	}
	for a, rfs := range byArea {
		if len(rfs) < 3 {
			continue
		}
		dead := 0
		var top []string
		sort.Slice(rfs, func(i, j int) bool { return len(rfs[i].Missing) > len(rfs[j].Missing) })
		for _, rf := range rfs {
			dead += len(rf.Missing)
			top = append(top, fmt.Sprintf("%s (%d)", rf.File, len(rf.Missing)))
		}
		out = append(out, &Finding{Sev: "medium", Layer: "hanging", Rule: "dead-reference", Title: fmt.Sprintf("%d agent files in %s point to %d paths that do not exist", len(rfs), a, dead), File: rfs[0].File, Line: rfs[0].missLine[rfs[0].Missing[0]],
			Detail: list(top, 6) + ". Agents follow these to files that are gone; a copied set of skills or rules usually carries the same broken links into every copy.",
			Fix:    "Fix the source the copies were made from, then regenerate or delete the copies."})
	}
	for _, rf := range rep.Rules {
		if rf.Auto && len(byArea[area(rf.File)]) >= 3 {
			continue // reported with its area
		}
		if len(rf.Missing) > 0 && !rf.Auto && !frontDoor(rf.File) {
			docs = append(docs, rf)
			docDead += len(rf.Missing)
		} else if len(rf.Missing) > 0 {
			sev, who := "low", "Readers start here and"
			if rf.Auto {
				sev, who = "medium", "Agents load this file on every task and"
			}
			out = append(out, &Finding{Sev: sev, Layer: "hanging", Rule: "dead-reference", Title: fmt.Sprintf("%d of %d paths this file points to do not exist", len(rf.Missing), rf.Refs), File: rf.File, Line: rf.missLine[rf.Missing[0]],
				Detail: list(rf.Missing, 8) + ". " + who + " follow these to files that are gone.",
				Fix:    "Update or remove the references; the rule they carried may be obsolete too."})
		}
		if rf.Auto {
			for _, b := range rf.Blocks {
				out = append(out, &Finding{Sev: "medium", Layer: "hanging", Rule: "foreign-block", Title: "Rules pasted in by a tool: " + b, File: rf.File,
					Detail: "A block written by someone else sits among the project's own rules. Agents read both as orders of equal weight, and nobody reviews them as one set.",
					Fix:    "Keep the lines that apply to this project, in the project's words, and remove the rest."})
			}
			if rf.Imperatives >= 40 {
				out = append(out, &Finding{Sev: "low", Layer: "tangle", Rule: "rule-load", Title: fmt.Sprintf("%d standing orders in one agent file", rf.Imperatives), File: rf.File,
					Detail: "Long lists of musts and nevers are followed partially, and later lines win over earlier ones in practice.",
					Fix:    "Keep the orders that a check cannot enforce; turn the rest into tests or lint rules."})
			}
		}
		for _, o := range rf.orders {
			k := normaliseOrder(o.text)
			if len(k) >= 40 {
				seen[k] = append(seen[k], fmt.Sprintf("%s:%d", rf.File, o.line))
			}
		}
	}
	if len(docs) > 0 {
		sort.Slice(docs, func(i, j int) bool { return len(docs[i].Missing) > len(docs[j].Missing) })
		var top []string
		for _, d := range docs {
			top = append(top, fmt.Sprintf("%s (%d)", d.File, len(d.Missing)))
		}
		out = append(out, &Finding{Sev: "low", Layer: "hanging", Rule: "dead-reference", Title: fmt.Sprintf("%d documents point to %d paths that do not exist", len(docs), docDead), File: docs[0].File, Line: docs[0].missLine[docs[0].Missing[0]],
			Detail: list(top, 8) + ". Changelogs, archives, logs and plans are not counted. The Rules tab lists every path.",
			Fix:    "Fix the documents people actually open first; delete the ones nobody maintains."})
	}
	auto := map[string]bool{}
	for _, rf := range rep.Rules {
		auto[rf.File] = rf.Auto
	}
	out = append(out, copiedRules(seen, auto)...)
	return out
}

// copiedRules joins files that share at least one written order into
// clusters, so that an agent definition copied for three tools, or one
// template pasted into forty documents, is one finding.
// Only clusters with at least one agent file count: two human documents
// quoting the same sentence is not a conflict an agent will act on.
func copiedRules(seen map[string][]string, auto map[string]bool) []*Finding {
	// Group by the set of areas the copies live in: 600 skills mirrored
	// between .claude/skills and .agents/skills is one finding, and so is a
	// boilerplate paragraph repeated across one folder of agent files.
	type group struct {
		areas []string
		files map[string]bool
		rules int
		first string
	}
	groups := map[string]*group{}
	for _, places := range seen {
		fs := map[string]bool{}
		as := map[string]bool{}
		agents := false
		for _, p := range places {
			f, _, _ := strings.Cut(p, ":")
			fs[f] = true
			as[area(f)] = true
			agents = agents || auto[f]
		}
		if len(fs) < 2 || !agents {
			continue
		}
		var areas []string
		for a := range as {
			areas = append(areas, a)
		}
		sort.Strings(areas)
		k := strings.Join(areas, "\x00")
		g := groups[k]
		if g == nil {
			g = &group{areas: areas, files: map[string]bool{}, first: places[0]}
			groups[k] = g
		}
		g.rules++
		for f := range fs {
			g.files[f] = true
		}
	}
	var out []*Finding
	if len(groups) > 3 {
		// Many overlapping groups mean one kit of agent rules installed for
		// several tools (.claude, .github, .cursor, ...): say that, once.
		files := map[string]bool{}
		tools := map[string]bool{}
		rules := 0
		first := ""
		for _, g := range groups {
			rules += g.rules
			for f := range g.files {
				files[f] = true
				tool, _, _ := strings.Cut(f, "/")
				if !strings.Contains(f, "/") {
					tool = "(root)"
				}
				tools[tool] = true
			}
			if first == "" || g.first < first {
				first = g.first
			}
		}
		var ts []string
		for t := range tools {
			ts = append(ts, t)
		}
		sort.Strings(ts)
		f, l, _ := strings.Cut(first, ":")
		var ln int
		fmt.Sscan(l, &ln)
		return []*Finding{{Sev: "medium", Layer: "hanging", Rule: "copied-rule", Title: fmt.Sprintf("The same agent rules are installed for %d tools: %d files repeat %d rules", len(ts), len(files), rules), File: f, Line: ln,
			Detail: "Copies live in " + list(ts, 8) + ". Each tool reads its own copy; the first edit made in one of them gives agents conflicting orders, and nobody sees which copy is current.",
			Fix:    "Keep one source and generate the tool folders from it, or keep only the tools you actually use."}}
	}
	for _, g := range groups {
		var files []string
		for f := range g.files {
			files = append(files, f)
		}
		sort.Strings(files)
		f, l, _ := strings.Cut(g.first, ":")
		var ln int
		fmt.Sscan(l, &ln)
		where := "in " + g.areas[0]
		if len(g.areas) > 1 {
			where = "across " + strings.Join(g.areas, ", ")
		}
		out = append(out, &Finding{Sev: "low", Layer: "hanging", Rule: "copied-rule", Title: fmt.Sprintf("%d files %s repeat %d of the same rules", len(files), where, g.rules), File: f, Line: ln,
			Detail: list(files, 6) + ". When one copy changes and the others do not, agents get two versions of the rule.",
			Fix:    "Keep the rules in one file and have the others point to it, or generate the copies from one source."})
	}
	return out
}

// area names the part of the repository a file belongs to, for grouping:
// .claude/skills, .agents/skills, .github/agents, docs, or (root).
func area(f string) string {
	parts := strings.Split(f, "/")
	switch {
	case len(parts) == 1:
		return "(root)"
	case strings.HasPrefix(parts[0], ".") && len(parts) > 2:
		return parts[0] + "/" + parts[1]
	default:
		return parts[0]
	}
}

// frontDoor files are the documents people open first.
func frontDoor(f string) bool {
	// The root, docs/ and .github/ only: a README in every package of a
	// monorepo, or in every translation under docs/i18n/xx/, is not the front door.
	if n := strings.Count(f, "/"); n > 1 || n == 1 && !strings.HasPrefix(f, ".github/") && !strings.HasPrefix(f, "docs/") {
		return false
	}
	b := strings.ToUpper(path.Base(f))
	return b == "README.MD" || b == "CONTRIBUTING.MD" || b == "SECURITY.MD"
}

func normaliseOrder(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'а' && r <= 'я' || r >= '0' && r <= '9' || r == ' ' {
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// checkCode looks for scripts that nothing runs.
func checkCode(rep *Report, rp *repo) []*Finding {
	var orphans []string
	for f := range rp.files {
		ext := path.Ext(f)
		dir := path.Dir(f)
		inScripts := strings.Contains("/"+dir+"/", "/scripts/") || strings.HasPrefix(dir, "run") || strings.Contains("/"+dir+"/", "/bin/")
		if !(ext == ".sh" || ext == ".bash" || ext == ".ps1" || (inScripts && ext == ".py" && !rp.files[path.Join(dir, "__init__.py")])) {
			continue
		}
		if strings.Contains(f, "test") {
			continue
		}
		b := path.Base(f)
		stem := strings.TrimSuffix(b, ext)
		own := tokenCounts(rp.text[f])
		if rp.tokens[b]-own[b] <= 0 && rp.tokens[stem]-own[stem] <= 0 {
			orphans = append(orphans, f)
		}
	}
	if len(orphans) == 0 {
		return nil
	}
	sort.Strings(orphans)
	return []*Finding{{Sev: "low", Layer: "hanging", Rule: "orphan-script", Title: fmt.Sprintf("%d scripts are not mentioned anywhere", len(orphans)), File: orphans[0],
		Detail: list(orphans, 10) + ". No workflow, Makefile, document or other script names them.",
		Fix:    "Delete them, or document when they are run."}}
}
