package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf16"

	"github.com/cert-herder/cert-herder/internal/certimport"
)

// printable shows text from files or the server without letting it control the terminal.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }) {
		return strconv.QuoteToGraphic(s)
	}
	return s
}

type printer struct {
	env    environment
	json   bool
	report *certimport.Report
	rows   []row
	dryRun bool
}

func (p *printer) print() {
	if p.json {
		p.printJSON()
	} else {
		p.printText()
	}
}

func (p *printer) printJSON() {
	out, err := json.MarshalIndent(struct {
		DryRun       bool                     `json:"dry_run"`
		Truncated    bool                     `json:"truncated"`
		Certificates []row                    `json:"certificates"`
		CAs          []certimport.Certificate `json:"cas"`
		Keys         []certimport.Key         `json:"keys"`
		Files        []certimport.File        `json:"files"`
		IgnoredFiles int                      `json:"ignored_files"`
		Findings     []certimport.Finding     `json:"findings,omitempty"`
	}{p.dryRun, p.report.Truncated, p.rows, p.report.CAs, p.report.Keys, p.report.Files, p.report.IgnoredFiles, p.report.Findings}, "", "  ")
	if err != nil {
		_, _ = fmt.Fprintln(p.env.stderr, "cert-herder-cli:", err)
		return
	}
	_, _ = fmt.Fprintln(p.env.stdout, asciiJSON(string(out)))
}

// asciiJSON escapes everything outside ASCII, which includes characters that control terminals.
func asciiJSON(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x7F:
			b.WriteRune(r)
		case r > 0xFFFF:
			hi, lo := utf16.EncodeRune(r)
			_, _ = fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		default:
			_, _ = fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

func (p *printer) printText() {
	w := p.env.stdout
	line := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format+"\n", args...) }
	p.table(w)

	section := heading(w)
	for i := range p.rows {
		r := &p.rows[i]
		if r.Message != "" {
			section("Notes", r.SuggestedName+": "+r.Message)
		}
		for _, f := range r.Findings {
			if f.Severity != certimport.Info && f.Code != certimport.CodeExpired {
				section("Notes", r.SuggestedName+": "+f.Message)
			}
		}
	}
	section = heading(w)
	for _, k := range p.report.Keys {
		section("Private keys without a certificate, not imported", strings.Join(k.Files, ", "))
	}
	section = heading(w)
	for _, f := range p.report.Files {
		for _, finding := range f.Findings {
			section("Files that need attention", f.Path+": "+finding.Message)
		}
	}
	section = heading(w)
	for _, f := range p.report.Findings {
		section("The directory", f.Message)
	}

	counts, order := map[string]int{}, []string{actionReady, actionCreated, actionNewVersion, actionPresent, actionSkipped, actionFailed}
	for i := range p.rows {
		counts[p.rows[i].Action]++
	}
	var parts []string
	for _, action := range order {
		if counts[action] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[action], p.describe(action)))
		}
	}
	if len(parts) == 0 {
		parts = []string{"no certificates found"}
	}
	line("\n%s", strings.Join(parts, ", "))
	if p.report.Truncated {
		line("INCOMPLETE: a limit was reached, so there may be more.")
	}
	if p.dryRun {
		line("Nothing was changed.")
	}
}

// heading returns a function that prints items below a title, which it prints once.
func heading(w io.Writer) func(title, item string) {
	started := false
	return func(title, item string) {
		if !started {
			_, _ = fmt.Fprintf(w, "\n%s:\n", title)
			started = true
		}
		_, _ = fmt.Fprintf(w, "  %s\n", printable(item))
	}
}

func (p *printer) table(w io.Writer) {
	if len(p.rows) == 0 {
		return
	}
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(t, "NAME\tEXPIRES\tKEY\tCHAIN\tRESULT\tFILE")
	for i := range p.rows {
		r := &p.rows[i]
		name := r.SuggestedName
		if r.ManagedName != "" {
			name = r.ManagedName
		}
		key := "no"
		if r.HasKey {
			key = "yes"
		}
		result := p.describe(r.Action)
		if r.Reason != "" {
			result += ": " + strings.ReplaceAll(r.Reason, "_", " ")
		}
		file := printable(r.Files[0])
		if n := len(r.Files) - 1; n > 0 {
			file += fmt.Sprintf(" and %d more", n)
		}
		_, _ = fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", printable(name), r.NotAfter.Format("2006-01-02"), key,
			strings.ReplaceAll(string(r.ChainStatus), "_", " "), printable(result), file)
	}
	_ = t.Flush()
}

func (p *printer) describe(action string) string {
	switch action {
	case actionReady:
		return "can be imported"
	case actionPresent:
		return "already stored"
	case actionCreated:
		if p.dryRun {
			return "to be created"
		}
	case actionNewVersion:
		if p.dryRun {
			return "to be added as a new version"
		}
		return "added as a new version"
	}
	return action
}
