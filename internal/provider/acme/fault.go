package acme

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	legoacme "github.com/go-acme/lego/v4/acme"

	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/outgoing"
)

const (
	noServer       = "the ACME server cannot be reached, takes too long, or does not answer like one"
	noCustomServer = "the CA at custom_acme_url cannot be reached, takes too long, does not answer like an ACME server, or has a private address; " +
		"for a CA in a private network, an administrator must add an issuer with the same directory_url or set " + outgoing.EnvCustomACMENetworks

	maxErrorText   = 2000
	maxProblemText = 500
	maxSubproblems = 10
)

// ownError is one whose whole text, with that of all it wraps, is fit to show.
type ownError struct{ error }

func (e ownError) Unwrap() error { return e.error }

// explain makes an error from an order fit to show. Everybody may see what is said here, and what a CA says in the way
// that ACME defines. Any other error, such as how a connection failed or what something else than a CA answered, would
// show an operator what is at an address, so only administrators see it.
func explain(err error, custom bool) error {
	text := noServer
	if custom {
		text = noCustomServer
	}
	switch {
	case err == nil:
		return nil
	case !presentable(err):
		if isType[*json.SyntaxError](err) || isType[*json.UnmarshalTypeError](err) {
			err = errors.New("the answer is not the JSON of an ACME server") // lego quotes it
		}
		return domain.WithDetails(text, limited(err))
	}
	return limited(err)
}

// presentable reports whether all causes of err are.
func presentable(err error) bool {
	switch e := err.(type) { //nolint:errorlint // this looks at each error of the chain
	case nil:
		return false
	case ownError:
		return true
	case *legoacme.ProblemDetails:
		return strings.HasPrefix(e.Type, problemPrefix)
	case interface{ Unwrap() []error }:
		list := e.Unwrap()
		return len(list) > 0 && !slices.ContainsFunc(list, func(err error) bool { return !presentable(err) })
	}
	return presentable(errors.Unwrap(err))
}

func limited(err error) error {
	if s := err.Error(); len(s) > maxErrorText {
		return redactedError{err, shorten(s, maxErrorText)}
	}
	return err
}

func isType[T error](err error) bool {
	_, ok := errors.AsType[T](err)
	return ok
}

// boundProblem shortens what a CA wrote.
func boundProblem(p *legoacme.ProblemDetails) {
	for _, s := range []*string{&p.Type, &p.Detail, &p.Instance, &p.Method, &p.URL} {
		*s = shorten(*s, maxProblemText)
	}
	p.SubProblems = p.SubProblems[:min(len(p.SubProblems), maxSubproblems)]
	for i := range p.SubProblems {
		p.SubProblems[i].Type, p.SubProblems[i].Detail = shorten(p.SubProblems[i].Type, maxProblemText), shorten(p.SubProblems[i].Detail, maxProblemText)
	}
}

func shorten(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "") + "..."
}
