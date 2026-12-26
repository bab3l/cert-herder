package storage

import (
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

const (
	maxPathValue = 253 // the longest DNS name
	maxPath      = 1024

	// wildcardSpelling replaces the leading "*." of a wildcard name. "*" and "+" have a meaning in
	// Vault policies and are awkward in shells.
	wildcardSpelling = "_wildcard."
)

// PathValues are the values a path template can use.
type PathValues struct {
	Tenant        string
	Consumer      string
	Name          string
	CertificateID uuid.UUID
}

// ValidatePathTemplate checks a template such as "certs/{consumer}/{name}". The placeholders are
// {tenant}, {consumer}, {name} and {certificate_id}.
//
// A template must contain {name} or {certificate_id}, and at most one placeholder between two
// slashes: with "{consumer}-{name}", consumer "a-b" with name "c" and consumer "a" with name "b-c"
// would share a path. Different values for a template's placeholders therefore always give
// different paths.
func ValidatePathTemplate(template string) error {
	_, err := ExpandPath(template, PathValues{Tenant: "t", Consumer: "c", Name: "n", CertificateID: uuid.Max})
	return err
}

// ExpandPath fills in a template. Values may contain ASCII letters, digits, ".", "-" and "_". A
// leading "*." is written as "_wildcard.".
func ExpandPath(template string, v PathValues) (string, error) {
	identified := false
	segments := strings.Split(template, "/")
	for i, segment := range segments {
		before, rest, found := strings.Cut(segment, "{")
		if found {
			placeholder, after, closed := strings.Cut(rest, "}")
			if !closed {
				return "", fmt.Errorf("path template %q: missing }", template)
			}
			if strings.Contains(after, "{") {
				return "", fmt.Errorf("path template %q: only one placeholder is allowed between slashes", template)
			}
			value, err := v.lookup(placeholder)
			if err != nil {
				return "", fmt.Errorf("path template %q: %w", template, err)
			}
			identified = identified || placeholder == "name" || placeholder == "certificate_id"
			segment = before + value + after
		}
		if err := checkSegment(segment); err != nil {
			return "", fmt.Errorf("path template %q: %w", template, err)
		}
		segments[i] = segment
	}
	if !identified {
		return "", fmt.Errorf("path template %q: needs {name} or {certificate_id}, or certificates would share a path", template)
	}
	path := strings.Join(segments, "/")
	if len(path) > maxPath {
		return "", fmt.Errorf("path template %q: path is longer than %d characters", template, maxPath)
	}
	return path, nil
}

func (v PathValues) lookup(placeholder string) (string, error) {
	var value string
	switch placeholder {
	case "tenant":
		value = v.Tenant
	case "consumer":
		value = v.Consumer
	case "name":
		value = v.Name
	case "certificate_id":
		if v.CertificateID == uuid.Nil {
			return "", errors.New("certificate_id is empty")
		}
		return v.CertificateID.String(), nil
	default:
		return "", fmt.Errorf("unknown placeholder {%s}", placeholder)
	}
	if strings.HasPrefix(value, wildcardSpelling) {
		return "", fmt.Errorf("%s %q: the prefix %q is reserved for wildcard names", placeholder, value, wildcardSpelling)
	}
	plain, wildcard := strings.CutPrefix(value, "*.")
	if len(value) > maxPathValue {
		return "", fmt.Errorf("%s is longer than %d characters", placeholder, maxPathValue)
	}
	if err := checkSegment(plain); err != nil {
		return "", fmt.Errorf("%s %q: %w", placeholder, value, err)
	}
	if wildcard {
		return wildcardSpelling + plain, nil
	}
	return plain, nil
}

func checkPath(path string) error {
	for _, segment := range strings.Split(path, "/") {
		if err := checkSegment(segment); err != nil {
			return err
		}
	}
	return nil
}

func checkSegment(s string) error {
	switch {
	case s == "":
		return errors.New("must not be empty")
	case !allowedInPath(s):
		return errors.New("only letters, digits, \".\", \"-\" and \"_\" are allowed")
	case s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, ".."):
		return errors.New("must not start or end with \".\" or contain \"..\"")
	}
	return nil
}

func allowedInPath(s string) bool {
	for i := range len(s) {
		c := s[i]
		letter := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
		digit := '0' <= c && c <= '9'
		if !letter && !digit && c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	return true
}
