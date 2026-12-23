package main

import (
	_ "embed"
	"encoding/json"
	"os"
	"strings"
)

//go:embed web/report.html
var reportHTML string

// writeHTML writes one self-contained page: the template with the scan
// result embedded as JSON. json.Marshal escapes <, > and &, so the data
// cannot close the script element it sits in.
func writeHTML(file string, r *Report) error {
	page, err := renderHTML(r)
	if err != nil {
		return err
	}
	return os.WriteFile(file, page, 0o644)
}

func renderHTML(r *Report) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return []byte(strings.Replace(reportHTML, "/*DATA*/null", string(b), 1)), nil
}
