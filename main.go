// Gloriole draws a map of a repository's CI/CD, the code it runs and the
// rules written for people and AI agents, and shows where those layers
// disagree: rules that point at nothing, checks that cannot fail, jobs
// that slow the build and steps that are dangerous. No AI is involved.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"time"
)

var version = "0.1.0-dev"

func main() {
	args := os.Args[1:]
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version") {
		fmt.Println("gloriole", version)
		return
	}
	// No arguments: open the page with the address field.
	if len(args) == 0 || args[0] == "ui" {
		if err := serve(!(len(args) > 1 && args[1] == "--no-open")); err != nil {
			fmt.Fprintln(os.Stderr, "gloriole:", err)
			os.Exit(1)
		}
		return
	}
	// Not in the usage: for measuring the checks against labelled findings.
	if len(args) > 0 && args[0] == "precision" {
		precisionMain(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "scan" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("gloriole", flag.ExitOnError)
	out := fs.String("o", "gloriole-report.html", "where to write the HTML map")
	js := fs.String("json", "", "also write the raw result as JSON")
	open := fs.Bool("open", false, "open the map in a browser")
	sarif := fs.String("sarif", "", "also write the findings as SARIF, for code scanning and aiheal")
	failOn := fs.String("fail-on", "", "exit with code 2 when a finding is at least this severe: high, medium or low")
	histFile := fs.String("history", "", "keep the scan history in this file (default: one file per repository in the user cache)")
	noHist := fs.Bool("no-history", false, "do not read or write the scan history")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: gloriole                 open the page in a browser")
		fmt.Fprintln(os.Stderr, "       gloriole [scan] DIR [-o report.html] [-json out.json] [-sarif out.sarif] [-fail-on high|medium|low] [-history FILE | -no-history] [-open]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
		fs.Parse(fs.Args()[1:])
	}
	if _, ok := sevRank[*failOn]; *failOn != "" && !ok {
		fmt.Fprintln(os.Stderr, "gloriole: -fail-on takes high, medium or low")
		os.Exit(1)
	}
	start := time.Now()
	if p := os.Getenv("GLORIOLE_CPUPROFILE"); p != "" {
		if f, err := os.Create(p); err == nil {
			pprof.StartCPUProfile(f)
			defer pprof.StopCPUProfile()
		}
	}
	r, err := Scan(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gloriole:", err)
		os.Exit(1)
	}
	if !*noHist {
		file := *histFile
		if file == "" {
			file, err = historyPath(dir)
		}
		if err == nil {
			err = applyHistory(r, file, gitHead(dir))
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "gloriole: history:", err)
		}
	}
	if *js != "" {
		b, _ := json.MarshalIndent(r, "", "  ")
		if err := os.WriteFile(*js, b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "gloriole:", err)
			os.Exit(1)
		}
	}
	if *sarif != "" {
		if err := writeSARIF(*sarif, r); err != nil {
			fmt.Fprintln(os.Stderr, "gloriole:", err)
			os.Exit(1)
		}
	}
	if err := writeHTML(*out, r); err != nil {
		fmt.Fprintln(os.Stderr, "gloriole:", err)
		os.Exit(1)
	}
	t := r.Totals
	fmt.Printf("%s: %d files, %d workflows (%d jobs, %d lines, %d of them inline shell, %d embedded programs), %d rule files (%d imperatives)\n",
		r.Repo, r.Files, len(r.Workflows), t.Jobs, t.WorkflowLines, t.InlineLines, t.Programs, t.RuleFiles, t.Imperatives)
	fmt.Printf("findings: %d high, %d medium, %d low  (%.1fs)\n", t.High, t.Medium, t.Low, time.Since(start).Seconds())
	if r.Since != "" {
		n := 0
		for _, f := range r.Findings {
			if f.New {
				n++
			}
		}
		fmt.Printf("since the last different scan: %d new, %d fixed\n", n, len(r.Fixed))
	}
	abs, _ := filepath.Abs(*out)
	fmt.Println("map:", abs)
	if *open {
		openBrowser(abs)
	}
	// A guard in CI: fail the build when something this severe is found.
	if *failOn != "" {
		if n := failing(r, *failOn); n > 0 {
			fmt.Printf("failing: %d %s at %s or worse\n", n, plural(n, "finding", "findings"), *failOn)
			os.Exit(2)
		}
	}
}

func openBrowser(path string) {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("cmd", "/c", "start", "", path)
	case "darwin":
		c = exec.Command("open", path)
	default:
		c = exec.Command("xdg-open", path)
	}
	_ = c.Start()
}
