package main

import (
	"encoding/json"
	"os"
	"strings"
)

// SARIF 2.1.0, the format code scanning tools exchange: GitHub code
// scanning, GitLab, aiheal and most IDEs read it.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	ShortDescription     sarifText         `json:"shortDescription"`
	Help                 sarifText         `json:"help"`
	DefaultConfiguration map[string]string `json:"defaultConfiguration"`
	Properties           map[string]any    `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	Physical sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	Artifact sarifArtifact `json:"artifactLocation"`
	Region   *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

var sarifLevel = map[string]string{"high": "error", "medium": "warning", "low": "note"}

// writeSARIF writes the findings as one SARIF run. A finding that spans
// several workflows gets one location for each.
func writeSARIF(file string, r *Report) error {
	run := sarifRun{Tool: sarifTool{Driver: sarifDriver{Name: "Gloriole", Version: version, InformationURI: "https://ecix.ee/"}}, Results: []sarifResult{}}
	seenRule := map[string]bool{}
	for _, f := range r.Findings {
		if !seenRule[f.Rule] {
			seenRule[f.Rule] = true
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{ID: f.Rule, ShortDescription: sarifText{f.Title}, Help: sarifText{f.Fix},
				DefaultConfiguration: map[string]string{"level": sarifLevel[f.Sev]}, Properties: map[string]any{"layer": f.Layer, "tags": []string{"ci", f.Layer}}})
		}
		msg := f.Title
		if f.Detail != "" {
			msg += ". " + f.Detail
		}
		if f.Fix != "" {
			msg += " Fix: " + f.Fix
		}
		res := sarifResult{RuleID: f.Rule, Level: sarifLevel[f.Sev], Message: sarifText{msg}}
		loc := func(file string, line int) {
			l := sarifLocation{Physical: sarifPhysical{Artifact: sarifArtifact{URI: file}}}
			if line > 0 {
				l.Physical.Region = &sarifRegion{StartLine: line}
			}
			res.Locations = append(res.Locations, l)
		}
		loc(f.File, f.Line)
		seen := map[string]bool{f.File: true}
		for _, w := range f.Where {
			file, _, _ := strings.Cut(w, "#")
			if !seen[file] {
				seen[file] = true
				loc(file, 0)
			}
		}
		res.PartialFingerprints = map[string]string{"gloriole/v1": f.ID}
		run.Results = append(run.Results, res)
	}
	b, err := json.MarshalIndent(sarifLog{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{run}}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, b, 0o644)
}

// failing counts the findings at or above a severity.
func failing(r *Report, level string) int {
	n := 0
	for _, f := range r.Findings {
		if sevRank[f.Sev] <= sevRank[level] {
			n++
		}
	}
	return n
}

var sevRank = map[string]int{"high": 0, "medium": 1, "low": 2}
