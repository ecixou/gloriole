package main

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// The delivery layer: what CI builds and ships. Dockerfiles, Compose files
// and Helm charts are placed next to the CI jobs that build or deploy
// them, so the map shows the road from a push to a running container,
// and where that road points at a file that is not there.

// Delivery is one Dockerfile, Compose file or Helm chart.
type Delivery struct {
	Kind     string   `json:"kind"` // dockerfile, compose or chart
	File     string   `json:"file"` // for a chart, its Chart.yaml
	Name     string   `json:"name"`
	Lines    int      `json:"lines"`
	Images   []string `json:"images,omitempty"`   // base images, service images, chart image
	Stages   int      `json:"stages,omitempty"`   // Dockerfile: FROM lines
	User     string   `json:"user,omitempty"`     // Dockerfile: user of the final stage
	Services []string `json:"services,omitempty"` // Compose: services
	Builds   []string `json:"builds,omitempty"`   // Compose: Dockerfiles it builds
	UsedBy   []string `json:"usedBy,omitempty"`   // file#job of CI jobs that build or deploy it
	Findings int      `json:"findings"`
	example  bool
}

var (
	reComposeFile = regexp.MustCompile(`(^|/)(docker-)?compose([.-][\w.-]+)?\.ya?ml$`)
	reExampleDir  = regexp.MustCompile(`(?i)(^|/)(examples?|samples?|templates?|demos?|fixtures?|testdata|tests?|docs?)/`)
	reSecretName  = regexp.MustCompile(`(?i)(^|_)(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)($|_)`)
	reNotSecret   = regexp.MustCompile(`(?i)_(FILE|PATH|DIR|URL|URI|ENDPOINT|LENGTH|ENABLED|TTL|EXPIRY|EXPIRES|NAME|HEADER|TYPE)$`)
	// cmm_password_dev, aSecretForYourSessions, my-local-secret: a value that says it is a placeholder.
	reDummyValue = regexp.MustCompile(`(?i)(^|[_-])(dev|local|test|example|sample|demo|changeme|password|placeholder)([_-]|$)|your|xxx`)
	dummyValues  = map[string]bool{"": true, "postgres": true, "password": true, "example": true, "changeme": true, "change-me": true, "secret": true, "root": true,
		"admin": true, "test": true, "dev": true, "local": true, "mysql": true, "pass": true, "xxx": true, "dummy": true, "fake": true, "none": true, "null": true, "true": true, "false": true}
	reDockerBuild = regexp.MustCompile(`(?:docker|podman|buildah)\s+(?:buildx\s+)?(?:build|bud)\b([^\n]*)`)
	reKaniko      = regexp.MustCompile(`executor\b[^\n]*--dockerfile[ =](\S+)`)
	reCompose     = regexp.MustCompile(`docker[ -]compose\b([^\n]*)`)
	reHelm        = regexp.MustCompile(`\bhelm\s+(upgrade|install|template|lint|package|dependency|dep)\b([^\n]*)`)
)

func isDockerfile(f string) bool {
	b := path.Base(f)
	return b == "Dockerfile" || b == "Containerfile" || strings.HasPrefix(b, "Dockerfile.") || strings.HasSuffix(b, ".Dockerfile") || strings.HasSuffix(b, ".dockerfile")
}

// readDelivery finds the delivery files and links them to CI jobs.
func readDelivery(rep *Report, rp *repo) ([]*Delivery, []*Finding) {
	var items []*Delivery
	byFile := map[string]*Delivery{}
	add := func(d *Delivery) {
		d.example = reExampleDir.MatchString(d.File) || fixture(d.File)
		items = append(items, d)
		byFile[d.File] = d
	}
	var out []*Finding
	var files []string
	for f := range rp.files {
		files = append(files, f)
	}
	sort.Strings(files)

	for _, f := range files {
		text, ok := rp.text[f]
		switch {
		case isDockerfile(f) && ok:
			d, _ := readDockerfile(f, text)
			add(d)
		case reComposeFile.MatchString(f) && ok && !strings.HasPrefix(f, ".github/"):
			if d := readCompose(f, text, rp); d != nil {
				add(d)
			}
		case path.Base(f) == "Chart.yaml" && ok:
			add(readChart(f, text, rp))
		}
	}
	if len(items) == 0 {
		return nil, nil
	}

	// Which CI jobs build or deploy each one, with make targets and scripts opened.
	g := &guardian{rp: rp}
	missing := map[string][]string{} // a path CI names that is not there -> places
	// Files a job writes itself (cat > Dockerfile.ci <<EOF) are not missing.
	written := map[string]bool{}
	for _, w := range rep.Workflows {
		for _, m := range reWrites.FindAllStringSubmatch(w.text, -1) {
			written[strings.TrimPrefix(m[1], "./")] = true
			written[path.Base(m[1])] = true
		}
	}
	link := func(p, by string, kind string, explicit bool) {
		p = strings.TrimSpace(p)
		p = strings.Trim(strings.TrimPrefix(strings.TrimPrefix(p, "$CI_PROJECT_DIR/"), "${CI_PROJECT_DIR}/"), `"'`)
		p = strings.TrimPrefix(path.Clean(p), "./")
		if p == "" || strings.ContainsAny(p, "${}*") {
			return
		}
		target := p
		if kind == "chart" {
			target = strings.TrimSuffix(p, "/") + "/Chart.yaml"
		}
		if d := byFile[target]; d != nil {
			if !has(d.UsedBy, by) {
				d.UsedBy = append(d.UsedBy, by)
			}
			return
		}
		// Written from another folder (a working-directory or a cd): accept
		// any delivery file whose path ends with it.
		for _, d := range items {
			if strings.HasSuffix(d.File, "/"+target) {
				if !has(d.UsedBy, by) {
					d.UsedBy = append(d.UsedBy, by)
				}
				return
			}
		}
		// Only a path CI names outright is reported missing; a default such
		// as the context's Dockerfile may be generated during the job.
		if !explicit || rp.ignored(p) || written[p] || written[path.Base(p)] {
			return
		}
		if kind == "chart" && (strings.Contains(p, "/") || strings.HasPrefix(p, ".")) && !rp.exists(p) && !strings.Contains(p, ":") {
			missing[p] = append(missing[p], by)
		}
		if kind != "chart" && !rp.exists(p) && rp.byBase[path.Base(p)] == nil {
			missing[p] = append(missing[p], by)
		}
	}
	for _, w := range rep.Workflows {
		for _, j := range w.Jobs {
			by := w.File + "#" + j.ID
			for _, s := range j.Steps {
				ev := g.stepEvidence(s)
				text := ev.text
				for _, m := range reDockerBuild.FindAllStringSubmatch(text, -1) {
					f, explicit := dockerfileOf(m[1])
					link(f, by, "dockerfile", explicit)
				}
				for _, m := range reKaniko.FindAllStringSubmatch(text, -1) {
					link(m[1], by, "dockerfile", true)
				}
				if strings.Contains(s.Uses, "docker/build-push-action") || strings.Contains(s.Uses, "redhat-actions/buildah-build") {
					file, ctx, explicit := "", ".", true
					if v := mget(s.with, "file"); v != nil {
						file = v.Value
					} else if v := mget(s.with, "dockerfiles"); v != nil {
						file = v.Value
					}
					if v := mget(s.with, "context"); v != nil && !strings.Contains(v.Value, "://") {
						ctx = v.Value
					}
					if file == "" {
						file, explicit = path.Join(ctx, "Dockerfile"), false
					}
					link(file, by, "dockerfile", explicit)
				}
				for _, m := range reCompose.FindAllStringSubmatch(text, -1) {
					fs := flagValues(m[1], "-f", "--file")
					if len(fs) == 0 {
						for _, c := range []string{"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"} {
							if byFile[c] != nil {
								fs = []string{c}
								break
							}
						}
					}
					for _, f := range fs {
						link(f, by, "compose", true)
					}
				}
				for _, m := range reHelm.FindAllStringSubmatch(text, -1) {
					for _, a := range strings.Fields(m[2]) {
						if strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
							continue
						}
						// repo/chart is a chart from a Helm repository, not a path.
						if strings.HasPrefix(a, "./") || strings.HasPrefix(a, "../") || a == "." || rp.dirs[strings.TrimSuffix(a, "/")] || strings.Contains(a, "charts/") {
							link(a, by, "chart", true)
						}
					}
				}
			}
		}
	}
	for _, d := range items {
		sort.Strings(d.UsedBy)
	}

	// ---- findings, one per kind of problem across the delivery files
	type hit struct{ where, what string }
	groups := map[string][]hit{}
	note := func(rule, file, what string) { groups[rule] = append(groups[rule], hit{file, what}) }
	// What ships: built or deployed by CI, or built by a Compose file that is.
	ships := map[string]bool{}
	for _, d := range items {
		if len(d.UsedBy) > 0 || d.Kind == "compose" && reProd.MatchString(path.Base(d.File)) {
			ships[d.File] = true
			for _, b := range d.Builds {
				ships[b] = true
			}
		}
	}
	for _, d := range items {
		if d.example {
			continue // an example or a test fixture, not what ships
		}
		text := rp.text[d.File]
		dev := reDevFile.MatchString(d.File)
		shipped := ships[d.File] && !dev
		switch d.Kind {
		case "dockerfile":
			for _, img := range d.Images {
				if shipped && floating(img) {
					note("floating-image", d.File, img)
				}
			}
			if shipped && (d.User == "" || d.User == "root" || d.User == "0" || strings.HasPrefix(d.User, "0:") || strings.HasPrefix(d.User, "root:")) {
				final := ""
				if len(d.Images) > 0 {
					final = d.Images[len(d.Images)-1]
				}
				if final != "scratch" && !strings.Contains(final, "nonroot") && !strings.Contains(final, "chainguard") && !strings.Contains(final, "distroless") {
					note("runs-as-root", d.File, d.File)
				}
			}
			for _, ln := range dockerInstructions(text) {
				ins, rest, _ := strings.Cut(ln.text, " ")
				switch strings.ToUpper(ins) {
				case "RUN":
					if !dev && rePipeSh.MatchString(rest) {
						note("curl-sh-image", d.File, fmt.Sprintf("%s:%d", d.File, ln.line))
					}
				case "ENV":
					for _, kv := range envPairs(rest) {
						if reSecretName.MatchString(kv[0]) && !reNotSecret.MatchString(kv[0]) && !rePublicVar.MatchString(kv[0]) && !dummyValues[strings.ToLower(strings.Trim(kv[1], `"'`))] {
							note("secret-in-image", d.File, fmt.Sprintf("%s (%s:%d)", kv[0], d.File, ln.line))
						}
					}
				case "ARG":
					name, _, _ := strings.Cut(strings.TrimSpace(rest), "=")
					if reSecretName.MatchString(name) && !reNotSecret.MatchString(name) && !rePublicVar.MatchString(name) {
						note("secret-build-arg", d.File, fmt.Sprintf("%s (%s:%d)", name, d.File, ln.line))
					}
				case "ADD":
					if !dev && strings.Contains(rest, "://") && !strings.Contains(rest, "--checksum") {
						note("add-url", d.File, fmt.Sprintf("%s:%d", d.File, ln.line))
					}
				}
				if up := strings.ToUpper(ins); shipped && (up == "COPY" || up == "ADD") && reCopyAll.MatchString(rest) {
					dir := path.Dir(d.File)
					if !rp.files[path.Join(dir, ".dockerignore")] && !rp.files[".dockerignore"] && !rp.files[d.File+".dockerignore"] {
						note("no-dockerignore", d.File, d.File)
					}
				}
			}
		case "compose":
			var doc yaml.Node
			if yaml.Unmarshal([]byte(text), &doc) != nil || len(doc.Content) == 0 {
				continue
			}
			prod := regexp.MustCompile(`(?i)prod`).MatchString(path.Base(d.File))
			svcs := mget(doc.Content[0], "services")
			if svcs == nil || svcs.Kind != yaml.MappingNode {
				continue
			}
			for i := 0; i+1 < len(svcs.Content); i += 2 {
				name, s := svcs.Content[i].Value, deref(svcs.Content[i+1])
				at := fmt.Sprintf("%s (%s:%d)", name, d.File, svcs.Content[i].Line)
				if dev {
					continue
				}
				if v := mget(s, "privileged"); v != nil && v.Value == "true" {
					note("privileged", d.File, at)
				}
				for _, v := range glFlat(mget(s, "volumes")) {
					if strings.Contains(v, "docker.sock") {
						note("docker-sock", d.File, at)
					}
				}
				if v := mget(s, "network_mode"); v != nil && v.Value == "host" {
					note("host-network", d.File, at)
				}
				if v := mget(s, "image"); v != nil && mget(s, "build") == nil && ships[d.File] && floating(v.Value) {
					note("floating-image", d.File, v.Value)
				}
				env := mget(s, "environment")
				var pairs [][2]string
				if env != nil && env.Kind == yaml.MappingNode {
					for k := 0; k+1 < len(env.Content); k += 2 {
						pairs = append(pairs, [2]string{env.Content[k].Value, env.Content[k+1].Value})
					}
				} else {
					for _, e := range glFlat(env) {
						k, v, _ := strings.Cut(e, "=")
						pairs = append(pairs, [2]string{k, v})
					}
				}
				for _, kv := range pairs {
					v := strings.ToLower(strings.Trim(kv[1], `"'`))
					if reSecretName.MatchString(kv[0]) && !reNotSecret.MatchString(kv[0]) && !strings.Contains(kv[1], "$") && !dummyValues[v] && !reDummyValue.MatchString(v) && (prod || len(v) >= 12) {
						note("secret-in-compose", d.File, fmt.Sprintf("%s in %s", kv[0], at))
					}
				}
			}
			for _, b := range d.Builds {
				if b != "" && !rp.exists(b) && !strings.ContainsAny(b, "${}") {
					missing[b] = append(missing[b], d.File)
				}
			}
		case "chart":
			for f, t := range rp.text {
				if !strings.HasPrefix(f, path.Dir(d.File)+"/") {
					continue
				}
				if regexp.MustCompile(`(?m)^\s*privileged:\s*true\b`).MatchString(t) {
					note("privileged", d.File, f)
				}
				if regexp.MustCompile(`(?m)^\s*hostNetwork:\s*true\b`).MatchString(t) {
					note("host-network", d.File, f)
				}
			}
		}
	}

	finding := func(rule, sev, layer, title, detail, fix string) {
		hs := groups[rule]
		if len(hs) == 0 {
			return
		}
		var where, what []string
		for _, h := range hs {
			if !has(where, h.where) {
				where = append(where, h.where)
			}
			if !has(what, h.what) {
				what = append(what, h.what)
			}
		}
		out = append(out, &Finding{Sev: sev, Layer: layer, Rule: rule, Title: fmt.Sprintf(title, len(what)), File: where[0], Where: where,
			Detail: list(what, 6) + ". " + detail, Fix: fix})
	}
	finding("secret-in-image", "high", "danger", "%d secrets are written into container images",
		"An ENV value stays in every layer after it, readable by anyone who can pull the image.", "Pass secrets at run time, or use RUN --mount=type=secret during the build.")
	finding("secret-in-compose", "medium", "danger", "%d secret values are written into Compose files",
		"They sit in the repository and in every clone of it.", "Read them from an env file kept out of git, or from Docker secrets.")
	finding("curl-sh-image", "medium", "danger", "Image builds pipe downloads into a shell in %d places",
		"Whatever the server returns that day becomes part of the image.", "Download a pinned version, check its checksum, then run it.")
	finding("privileged", "medium", "danger", "%d containers run privileged",
		"A privileged container can do anything the host can.", "Grant only the capabilities it needs with cap_add, or remove the flag.")
	finding("docker-sock", "medium", "danger", "%d containers get the host's Docker socket",
		"Whoever controls the container controls every container on the host, and the host itself.", "Remove the mount, or put a socket proxy with a narrow allow-list in front of it.")
	finding("secret-build-arg", "low", "danger", "%d secrets are passed as build arguments",
		"Build arguments are recorded in the image history.", "Use RUN --mount=type=secret instead of ARG.")
	finding("host-network", "low", "danger", "%d containers share the host's network",
		"They see every port on the host and skip the network isolation Docker gives.", "Publish the ports you need instead.")
	finding("runs-as-root", "low", "danger", "%d images run as root",
		"No USER is set for the final stage, so the process runs as root inside the container.", "Add a USER line with an unprivileged user to the final stage.")
	finding("floating-image", "low", "slow", "%d images are taken by a moving tag",
		"latest, or no tag at all, gives a different image on the next build, and a build that worked yesterday may not today.", "Pin a version tag, or a digest for what ships.")
	finding("add-url", "low", "danger", "ADD downloads files without a checksum in %d places",
		"The file can change on the server between builds.", "Use ADD --checksum=sha256:..., or download and verify in a RUN step.")
	finding("no-dockerignore", "low", "slow", "%d images copy the whole folder with no .dockerignore",
		".git, local .env files and build output go into the build context, slow every build and may end up in the image.", "Add a .dockerignore next to the Dockerfile.")

	if len(missing) > 0 {
		var ps, where []string
		for p, bys := range missing {
			ps = append(ps, p)
			for _, b := range bys {
				if !has(where, b) {
					where = append(where, b)
				}
			}
		}
		sort.Strings(ps)
		sort.Strings(where)
		file, _, _ := strings.Cut(where[0], "#")
		out = append(out, &Finding{Sev: "medium", Layer: "hanging", Rule: "missing-delivery-file", Title: fmt.Sprintf("CI builds or deploys %d %s that %s not exist", len(ps), plural(len(ps), "file", "files"), plural(len(ps), "does", "do")),
			File: file, Where: where, Detail: list(ps, 6) + ". The job fails when it gets there, or builds something else than the one meant.",
			Fix: "Fix the path, or remove the step that uses it."})
	}
	for _, f := range out {
		for _, w := range f.Where {
			if d := byFile[w]; d != nil {
				d.Findings++
			}
		}
	}
	return items, out
}

var (
	reProd      = regexp.MustCompile(`(?i)prod`)
	reDevFile   = regexp.MustCompile(`(?i)(^|/)\.devcontainer/|(^|[./_-])(dev|develop|development|local|test|tests|ci|e2e|debug|sandbox)([./_-]|$)`)
	rePublicVar = regexp.MustCompile(`^(NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|EXPO_PUBLIC_|GATSBY_)`)
)

var (
	reDockerHeredoc = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)
	reWrites        = regexp.MustCompile(`(?:>|\btee\s+(?:-a\s+)?)\s*["']?([\w./-]*(?:Dockerfile|Containerfile|compose)[\w./-]*)`)
)

var reCopyAll = regexp.MustCompile(`(^|\s)(--\S+\s+)*\.\/?\s+\S+\s*$`)

// floating: an image reference that names no fixed version.
func floating(img string) bool {
	if img == "" || img == "scratch" || strings.ContainsAny(img, "${}") || strings.Contains(img, "@sha256:") {
		return false
	}
	last := img[strings.LastIndex(img, "/")+1:]
	_, tag, ok := strings.Cut(last, ":")
	return !ok || tag == "latest"
}

type dline struct {
	text string
	line int
}

// dockerInstructions joins continued lines and drops comments.
func dockerInstructions(text string) []dline {
	var out []dline
	var cur strings.Builder
	start := 0
	heredoc := ""
	for i, ln := range strings.Split(text, "\n") {
		t := strings.TrimSpace(ln)
		if heredoc != "" {
			// The body of RUN <<EOF ... EOF is a script, not instructions.
			if t == heredoc {
				heredoc = ""
			}
			continue
		}
		if m := reDockerHeredoc.FindStringSubmatch(t); m != nil && cur.Len() == 0 {
			heredoc = m[1]
			out = append(out, dline{t, i + 1})
			continue
		}
		if cur.Len() == 0 && (t == "" || strings.HasPrefix(t, "#")) {
			continue
		}
		if cur.Len() == 0 {
			start = i + 1
		}
		if strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasSuffix(t, "\\") {
			cur.WriteString(strings.TrimSuffix(t, "\\") + " ")
			continue
		}
		cur.WriteString(t)
		out = append(out, dline{cur.String(), start})
		cur.Reset()
		if m := reDockerHeredoc.FindStringSubmatch(t); m != nil {
			heredoc = m[1] // the last line of a continued RUN opens a heredoc
		}
	}
	if cur.Len() > 0 {
		out = append(out, dline{cur.String(), start})
	}
	return out
}

func readDockerfile(f, text string) (*Delivery, map[string]bool) {
	d := &Delivery{Kind: "dockerfile", File: f, Name: f, Lines: strings.Count(text, "\n") + 1}
	names := map[string]bool{}
	user := ""
	for _, ln := range dockerInstructions(text) {
		ins, rest, _ := strings.Cut(ln.text, " ")
		switch strings.ToUpper(ins) {
		case "FROM":
			d.Stages++
			user = ""
			fs := strings.Fields(rest)
			var img string
			for k := 0; k < len(fs); k++ {
				if strings.HasPrefix(fs[k], "--") {
					continue
				}
				if img == "" {
					img = fs[k]
				} else if strings.EqualFold(fs[k], "as") && k+1 < len(fs) {
					names[strings.ToLower(fs[k+1])] = true
				}
			}
			if img != "" && !names[strings.ToLower(img)] {
				d.Images = append(d.Images, img)
			}
		case "USER":
			user = strings.TrimSpace(rest)
		}
	}
	d.User = user
	return d, names
}

func readCompose(f, text string, rp *repo) *Delivery {
	var doc yaml.Node
	if yaml.Unmarshal([]byte(text), &doc) != nil || len(doc.Content) == 0 {
		return nil
	}
	svcs := mget(doc.Content[0], "services")
	if svcs == nil || svcs.Kind != yaml.MappingNode {
		return nil
	}
	d := &Delivery{Kind: "compose", File: f, Name: f, Lines: strings.Count(text, "\n") + 1}
	for i := 0; i+1 < len(svcs.Content); i += 2 {
		name, s := svcs.Content[i].Value, deref(svcs.Content[i+1])
		d.Services = append(d.Services, name)
		if v := mget(s, "image"); v != nil {
			d.Images = append(d.Images, v.Value)
		}
		if b := mget(s, "build"); b != nil {
			ctx, file := ".", "Dockerfile"
			if b.Kind == yaml.ScalarNode {
				ctx = b.Value
			} else {
				if v := mget(b, "context"); v != nil {
					ctx = v.Value
				}
				if v := mget(b, "dockerfile"); v != nil {
					file = v.Value
				}
			}
			if strings.Contains(ctx, "://") {
				continue
			}
			p := path.Clean(path.Join(path.Dir(f), ctx, file))
			if !has(d.Builds, p) {
				d.Builds = append(d.Builds, p)
			}
		}
	}
	return d
}

func readChart(f, text string, rp *repo) *Delivery {
	d := &Delivery{Kind: "chart", File: f, Name: path.Dir(f), Lines: strings.Count(text, "\n") + 1}
	var c struct {
		Name string `yaml:"name"`
	}
	if yaml.Unmarshal([]byte(text), &c) == nil && c.Name != "" {
		d.Name = c.Name
	}
	if v, ok := rp.text[path.Join(path.Dir(f), "values.yaml")]; ok {
		var vals struct {
			Image struct {
				Repository string `yaml:"repository"`
				Tag        any    `yaml:"tag"`
			} `yaml:"image"`
		}
		if yaml.Unmarshal([]byte(v), &vals) == nil && vals.Image.Repository != "" {
			img := vals.Image.Repository
			if t := fmt.Sprint(vals.Image.Tag); vals.Image.Tag != nil && t != "" {
				img += ":" + t
			}
			d.Images = append(d.Images, img)
		}
	}
	return d
}

// dockerfileOf reads a docker build command line: -f FILE, or the context
// folder's Dockerfile.
func dockerfileOf(args string) (string, bool) {
	if fs := flagValues(args, "-f", "--file"); len(fs) > 0 {
		return fs[0], true
	}
	fields := strings.Fields(args)
	ctx := "."
	for k := 0; k < len(fields); k++ {
		a := fields[k]
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && k+1 < len(fields) && !strings.HasPrefix(fields[k+1], "-") && a != "--push" && a != "--load" && a != "--pull" && a != "--no-cache" && a != "-q" && a != "--quiet" && a != "--rm" {
				k++ // the flag's value
			}
			continue
		}
		if a == "\\" || a == "&&" {
			break
		}
		ctx = a
	}
	if strings.Contains(ctx, "://") || ctx == "-" {
		return "", false
	}
	return path.Join(ctx, "Dockerfile"), false
}

// flagValues collects the values of a flag: -f a.yml --file=b.yml.
func flagValues(args string, names ...string) []string {
	var out []string
	fs := strings.Fields(args)
	for k := 0; k < len(fs); k++ {
		for _, n := range names {
			if fs[k] == n && k+1 < len(fs) {
				out = append(out, fs[k+1])
			} else if v, ok := strings.CutPrefix(fs[k], n+"="); ok {
				out = append(out, v)
			}
		}
	}
	return out
}

// envPairs reads ENV a=b c=d, or the old ENV a b form.
func envPairs(rest string) [][2]string {
	rest = strings.TrimSpace(rest)
	if !strings.Contains(strings.Fields(rest + " x")[0], "=") {
		k, v, _ := strings.Cut(rest, " ")
		return [][2]string{{k, strings.TrimSpace(v)}}
	}
	var out [][2]string
	for _, f := range strings.Fields(rest) {
		if k, v, ok := strings.Cut(f, "="); ok {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}
