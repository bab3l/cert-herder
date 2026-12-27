package certimport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// PFXProcess calls [ServePFX] in another process. It passes the request to its input and
// returns its output. Both contain passwords or keys, so they must not be logged or put in
// arguments, files or errors.
//
// It returns [ErrPFXLimit] if the process had to be stopped. Any other error means that no
// PKCS#12 file can be opened, and ends the import.
type PFXProcess func(ctx context.Context, request []byte) (response []byte, err error)

// ErrPFXLimit means that opening a PKCS#12 file took more than it is allowed to.
var ErrPFXLimit = errors.New("it took too much time or memory")

type pfxRequest struct {
	Data       []byte
	Passwords  [][]byte // as bytes, because JSON would change text that is not UTF-8
	Iterations int64
}

type pfxResponse struct {
	Certificates [][]byte
	Key          []byte
	Iterations   int64  // left over
	Failure      string // a key of pfxFailures, "other" or empty
	Message      string
}

var pfxFailures = map[string]error{
	"password": errWrongPassword, "costly": errTooCostly, "malformed": errMalformed, "key": errKey,
}

// pfxFailure is an error that came from the other process.
type pfxFailure struct {
	kind    error // nil for others
	message string
}

func (e pfxFailure) Error() string { return e.message }
func (e pfxFailure) Unwrap() error { return e.kind }

// processError means that the other process does not work.
type processError struct{ err error }

func (e processError) Error() string { return "open PKCS#12 file in another process: " + e.err.Error() }
func (e processError) Unwrap() error { return e.err }

// ServePFX is the other side of a [PFXProcess]: it handles one request.
func ServePFX(r io.Reader, w io.Writer) error {
	var req pfxRequest
	if err := json.NewDecoder(r).Decode(&req); err != nil {
		return errors.New("invalid request") // without details, which could quote the request
	}
	passwords := make([]string, len(req.Passwords))
	for i, p := range req.Passwords {
		passwords[i] = string(p)
	}
	content, err := openPFX(context.Background(), req.Data, passwords, &req.Iterations)
	res := pfxResponse{Iterations: req.Iterations}
	if err != nil {
		res.Failure, res.Message = "other", err.Error()
		for name, kind := range pfxFailures {
			if errors.Is(err, kind) {
				res.Failure = name
			}
		}
	} else {
		res.Certificates, res.Key = content.certs, content.key
	}
	return json.NewEncoder(w).Encode(res)
}

// open does what openPFX does.
func (p PFXProcess) open(ctx context.Context, der []byte, passwords []string, left *int64) (*pfxContent, error) {
	req := pfxRequest{Data: der, Iterations: *left}
	for _, pw := range passwords {
		req.Passwords = append(req.Passwords, []byte(pw))
	}
	text, err := json.Marshal(req)
	if err != nil {
		return nil, processError{err}
	}
	text, err = p(ctx, text)
	if errors.Is(err, ErrPFXLimit) {
		return nil, ErrPFXLimit
	}
	if err != nil {
		return nil, processError{err}
	}
	var res pfxResponse
	if json.Unmarshal(text, &res) != nil {
		return nil, processError{fmt.Errorf("invalid response of %d bytes", len(text))}
	}
	*left = res.Iterations
	if res.Failure != "" {
		return nil, pfxFailure{pfxFailures[res.Failure], res.Message}
	}
	return &pfxContent{certs: res.Certificates, key: res.Key}, nil
}
