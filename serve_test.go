package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGuardTurnsAwayOtherSites(t *testing.T) {
	s := &server{host: "127.0.0.1:5555"}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := s.guard(ok)
	for _, c := range []struct {
		name, method, host, hdr string
		want                    int
	}{
		{"own page", "POST", "127.0.0.1:5555", "1", 200},
		{"form on another site", "POST", "127.0.0.1:5555", "", 403},
		{"dns rebinding", "GET", "evil.example:5555", "", 403},
		{"plain get", "GET", "127.0.0.1:5555", "", 200},
	} {
		req := httptest.NewRequest(c.method, "/scan", strings.NewReader("{}"))
		req.Host = c.host
		if c.hdr != "" {
			req.Header.Set("X-Gloriole", c.hdr)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, rec.Code, c.want)
		}
	}
}

func TestAnalyseAddresses(t *testing.T) {
	if _, err := analyse(context.Background(), ""); err == nil {
		t.Error("an empty address should be refused")
	}
	if _, err := analyse(context.Background(), "/no/such/folder/here"); err == nil || !strings.Contains(err.Error(), "no folder") {
		t.Errorf("a missing folder should say so, got %v", err)
	}
	if _, err := analyse(context.Background(), "--upload-pack=touch /tmp/x"); err == nil {
		t.Error("an option passed as an address should be refused")
	}
	root := t.TempDir()
	write(t, root, ".github/workflows/ci.yml", "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
	r, err := analyse(context.Background(), root)
	if err != nil || len(r.Workflows) != 1 {
		t.Errorf("a local folder should scan: %v %v", err, r)
	}
	for in, want := range map[string]string{
		"https://github.com/ecixou/nimbai.git": "ecixou/nimbai",
		"git@host.example:team/api.git":        "team/api",
		"https://gitlab.com/a/b/":              "a/b",
	} {
		if got := repoName(in); got != want {
			t.Errorf("repoName(%q) = %q, want %q", in, got, want)
		}
	}
}
