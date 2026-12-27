package web

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/cert-herder/cert-herder/internal/api/apierr"
)

const conflictText = "Someone else, or cert-herder itself, changed this after you opened the page. Nothing was saved, and what you entered is still below. " +
	"Saving again replaces what is stored now."

// setting is something that a form can change.
type setting struct {
	name, label string
	show        func(values []string) string
}

// difference is a setting that is stored with another value than the one sent.
type difference struct{ Label, Stored, Sent string }

func differences(settings []setting, stored, sent map[string][]string) []difference {
	var out []difference
	for _, s := range settings {
		if a, b := s.show(stored[s.name]), s.show(sent[s.name]); a != b {
			out = append(out, difference{s.label, a, b})
		}
	}
	return out
}

// outdated reports whether an update was refused because the form was based on an older revision.
func outdated(err error) bool {
	var e *apierr.Error
	return errors.As(err, &e) && e.Code == "changed"
}

// conflict is the form to show then: what was sent, but based on what is stored now, and what the two differ in.
func conflict(settings []setting, stored, sent map[string][]string) form {
	v := map[string][]string{}
	for k, values := range sent {
		v[k] = values
	}
	v["revision"] = stored["revision"]
	return form{v: v, Error: conflictText, changes: differences(settings, stored, sent)}
}

// revision returns the one that the form was made from. The API refuses 0, which no object has.
func (c *call) revision() int64 {
	n, _ := strconv.ParseInt(c.PostFormValue("revision"), 10, 64)
	return n
}

func showText(v []string) string { return strings.TrimSpace(strings.Join(v, ", ")) }

func showLines(v []string) string { return strings.Join(splitWords(strings.Join(v, "\n")), ", ") }

// showPEM makes the line ends of a browser the same as the stored ones.
func showPEM(v []string) string { return strings.ReplaceAll(showText(v), "\r\n", "\n") }

func showProof(v []string) string {
	if slices.Contains(v, "http-01") {
		return "File on the web server (http-01)"
	}
	return "DNS record (dns-01)"
}

func showBox(v []string) string {
	if strings.Join(v, "") != "" {
		return "Yes"
	}
	return "No"
}

// showChoice names what is chosen from a list.
func showChoice(options []link) func([]string) string {
	return func(v []string) string {
		var out []string
		for _, id := range v {
			i := slices.IndexFunc(options, func(o link) bool { return o.Path == id })
			switch {
			case i >= 0:
				out = append(out, options[i].Text)
			case id != "":
				out = append(out, id)
			}
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
}

func objectLinks(prefix string, list []object) []link {
	out := make([]link, len(list))
	for i, o := range list {
		out[i] = link{prefix + o.text("id"), o.text("name")}
	}
	return out
}
