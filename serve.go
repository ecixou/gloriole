package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/start.html
var startHTML string

// One scan the page has asked for, kept in memory for this session.
type session struct {
	ID   string    `json:"id"`
	Repo string    `json:"repo"`
	Src  string    `json:"src"`
	High int       `json:"high"`
	Med  int       `json:"medium"`
	Low  int       `json:"low"`
	Secs float64   `json:"secs"`
	When time.Time `json:"when"`
	page []byte
}

type server struct {
	mu    sync.Mutex
	scans []*session
	host  string // 127.0.0.1:port, the only Host header accepted
}

var (
	reGitURL   = regexp.MustCompile(`^(https://|ssh://|git@)[^\s]+$`)
	reShortGit = regexp.MustCompile(`^(github\.com|gitlab\.com|codeberg\.org|bitbucket\.org)/[\w.-]+/[\w.-]+/?$`)
)

// serve starts the local page: an address field and an Analyze button.
// It listens on the loopback interface only and opens the browser.
func serve(open bool) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	s := &server{host: ln.Addr().String()}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.start)
	mux.HandleFunc("/scan", s.scan)
	mux.HandleFunc("/recent", s.recent)
	mux.HandleFunc("/r/", s.report)
	url := "http://" + s.host + "/"
	fmt.Println("gloriole", version, "is open at", url)
	fmt.Println("Press Ctrl+C to stop.")
	if open {
		openBrowser(url)
	}
	return http.Serve(ln, s.guard(mux))
}

// guard turns away requests that did not come from our own page: another
// Host header means DNS rebinding, a POST without our header means a form
// on some other site.
func (s *server) guard(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.host {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost && r.Header.Get("X-Gloriole") != "1" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

func (s *server) start(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	page := strings.Replace(startHTML, "/*VERSION*/", version, 1)
	w.Write([]byte(page))
}

func (s *server) recent(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*session, 0, len(s.scans))
	for i := len(s.scans) - 1; i >= 0; i-- {
		out = append(out, s.scans[i])
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (s *server) report(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/r/")
	s.mu.Lock()
	var page []byte
	for _, x := range s.scans {
		if x.ID == id {
			page = x.page
		}
	}
	s.mu.Unlock()
	if page == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(page)
}

func (s *server) scan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Src string `json:"src"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		fail(w, "Could not read the request.")
		return
	}
	start := time.Now()
	rep, err := analyse(r.Context(), strings.TrimSpace(req.Src))
	if err != nil {
		fail(w, err.Error())
		return
	}
	page, err := renderHTML(rep)
	if err != nil {
		fail(w, err.Error())
		return
	}
	s.mu.Lock()
	x := &session{ID: strconv.FormatInt(time.Now().UnixNano(), 36), Repo: rep.Repo, Src: req.Src,
		High: rep.Totals.High, Med: rep.Totals.Medium, Low: rep.Totals.Low,
		Secs: time.Since(start).Seconds(), When: time.Now(), page: page}
	s.scans = append(s.scans, x)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": x.ID})
}

func fail(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// analyse scans a folder on this machine, or clones a git address into a
// temporary folder, scans it and removes it again. Nothing is run from it.
func analyse(ctx context.Context, src string) (*Report, error) {
	if src == "" {
		return nil, errors.New("Give a folder on this computer or a git address.")
	}
	if reShortGit.MatchString(src) {
		src = "https://" + strings.TrimSuffix(src, "/")
	}
	if !reGitURL.MatchString(src) {
		dir := src
		if strings.HasPrefix(dir, "~") {
			if home, err := os.UserHomeDir(); err == nil {
				dir = filepath.Join(home, dir[1:])
			}
		}
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			return nil, fmt.Errorf("There is no folder at %s.", src)
		}
		rep, err := Scan(dir)
		if err == nil {
			withHistory(rep, dir)
		}
		return rep, err
	}
	tmp, err := os.MkdirTemp("", "gloriole-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	dst := filepath.Join(tmp, "repo")
	// "--" ends the options: an address cannot pass itself off as a flag.
	cmd := exec.CommandContext(ctx, "git", "clone", "--depth", "1", "--single-branch", "--no-tags", "-q", "--", src, dst)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("git is not installed on this computer, so a remote address cannot be read. Give a local folder instead.")
		}
		msg := strings.TrimSpace(string(out))
		if ctx.Err() != nil {
			msg = "it took longer than five minutes"
		}
		return nil, fmt.Errorf("Could not clone %s: %s", src, msg)
	}
	rep, err := Scan(dst)
	if err != nil {
		return nil, err
	}
	rep.Repo = repoName(src)
	withHistory(rep, dst)
	return rep, nil
}

// withHistory adds the scan history to a page scan; a history that cannot
// be kept does not stop the scan.
func withHistory(rep *Report, dir string) {
	file, err := historyPath(dir) // a clone's origin is the address it came from
	if err == nil {
		err = applyHistory(rep, file, gitHead(dir))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gloriole: history:", err)
	}
}

// repoName turns an address into owner/name for the page title.
func repoName(src string) string {
	s := strings.TrimSuffix(strings.TrimSuffix(src, "/"), ".git")
	s = strings.ReplaceAll(s, ":", "/")
	parts := strings.Split(s, "/")
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "/" + parts[len(parts)-1]
	}
	return s
}
