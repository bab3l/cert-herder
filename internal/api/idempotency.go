package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/bab3l/cert-herder/internal/api/apierr"
	"github.com/bab3l/cert-herder/internal/apikey"
	"github.com/bab3l/cert-herder/internal/domain"
	"github.com/bab3l/cert-herder/internal/port"
)

const (
	idempotencyKey  = "Idempotency-Key"
	replayed        = "Idempotency-Replayed"
	maxKeyLength    = 255
	finishKeyWithin = 10 * time.Second
)

// attempt is one of possibly several at a request with an idempotency key.
type attempt struct {
	*domain.RequestClaim
	// created is set as soon as the request has changed something.
	created bool
	// found means that an earlier attempt made the object.
	found bool
	// exists looks for the object, whichever attempt made it.
	exists func() bool
	// nothing means that the request was only a trial, so its answer is not worth keeping.
	nothing bool
}

type objectIDKey struct{}

// WithObjectID is for callers inside this program. A request with this context that creates an API key gives it
// this ID, so that the database refuses to make it twice. Nothing that a client sends can set it.
func WithObjectID(ctx context.Context, id uuid.UUID) context.Context {
	return context.WithValue(ctx, objectIDKey{}, id)
}

// newID returns the ID for the object that the request creates.
func (c *call) newID() uuid.UUID {
	if c.attempt != nil {
		return c.attempt.ObjectID
	}
	if id, ok := c.Context().Value(objectIDKey{}).(uuid.UUID); ok {
		return id
	}
	return uuid.New()
}

// created notes that the object exists, so that a repeat after an error returns it instead of trying again.
func (c *call) created() {
	if c.attempt != nil {
		c.attempt.created = true
	}
}

// createdAs is created for a request that may have found an object with another ID instead of creating one.
func (c *call) createdAs(id uuid.UUID) {
	c.created()
	if c.attempt == nil || c.attempt.ObjectID == id {
		return
	}
	c.attempt.ObjectID = id
	if err := c.store.SetRequestObject(context.WithoutCancel(c.Context()), c.attempt.RequestClaim); err != nil {
		slog.ErrorContext(c.Context(), "idempotency key: store the object's ID", "error", err)
	}
}

// nothing notes that the request changes nothing, so that a repeat runs again.
func (c *call) nothing() {
	if c.attempt != nil {
		c.attempt.nothing = true
	}
}

// before returns what an interrupted attempt at the same request has created, or nil. That attempt may not have got to
// the audit log, so the caller must log the creation again; see [Handlers.auditIn].
func before[T any](c *call, get func(uuid.UUID) (*T, error)) (*T, error) {
	if c.attempt == nil {
		return nil, nil
	}
	c.attempt.exists = func() bool {
		v, err := get(c.attempt.ObjectID)
		return err == nil && v != nil
	}
	if !c.attempt.Resumed {
		return nil, nil
	}
	v, err := get(c.attempt.ObjectID)
	if v != nil {
		c.created()
		c.attempt.found = true
	}
	return v, err
}

func requestKey(h http.Header) (string, error) {
	values := h.Values(idempotencyKey)
	if len(values) == 0 {
		return "", nil
	}
	invisible := func(r rune) bool { return r < '!' || r > '~' }
	if len(values) > 1 || values[0] == "" || len(values[0]) > maxKeyLength || strings.ContainsFunc(values[0], invisible) {
		return "", domain.InvalidError("Idempotency-Key must be sent once, and have 1 to 255 visible ASCII characters")
	}
	return values[0], nil
}

// once makes a handler that creates something safe to repeat with an idempotency key. The handler must use
// [call.newID] for the object, call [call.created], and look for the object with [before]. It runs only once
// at a time for each key. Checks that depend on the caller's rights must also be in replayable, since a replay
// does not run the handler.
func (h *Handlers) once(handle func(*call) error, replayable ...func(*call) error) func(*call) error {
	return func(c *call) error {
		key, err := requestKey(c.Header)
		if err != nil {
			return err
		}
		if key == "" {
			return handle(c)
		}
		if c.caller.CredentialID == uuid.Nil {
			return domain.InvalidError("Idempotency-Key needs an API key")
		}
		for _, check := range replayable {
			if err := check(c); err != nil {
				return err
			}
		}
		body, err := io.ReadAll(c.Body)
		if err != nil {
			return bodyError(err)
		}
		apiKey, _, _, err := apikey.Generate()
		if err != nil {
			return err
		}
		// The body can hold secrets, and so the digest is stored only encrypted.
		digest := sha256.Sum256(append([]byte(c.Method+" "+c.URL.RequestURI()+"\n"), body...))
		// Not c.store, which can be another tenant's.
		store := h.Stores.Tenant(c.caller.TenantID)
		claim, err := store.ClaimRequest(c.Context(), domain.IdempotentRequest{
			CredentialID: c.caller.CredentialID, Key: key, Digest: digest[:], APIKey: apiKey,
		}, time.Now())
		if err != nil {
			return err
		}
		if claim.Answer != nil {
			c.w.Header().Set(replayed, "true")
			sendStored(c.w, *claim.Answer)
			return nil
		}

		// What follows must be recorded, even if the client has gone.
		finish := func(what string, do func(context.Context) error) {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Context()), finishKeyWithin)
			defer cancel()
			if err := do(ctx); err != nil {
				slog.ErrorContext(ctx, "idempotency key: "+what, "error", err)
			}
		}
		release := func(ctx context.Context) error { return store.ReleaseRequest(ctx, claim) }
		forget := func(ctx context.Context) error { return store.ForgetRequest(ctx, claim) }
		returned := false
		defer func() {
			if !returned { // the handler panicked
				finish("release", release)
			}
		}()
		req, out := *c.Request, &recorder{header: http.Header{}}
		req.Body = io.NopCloser(bytes.NewReader(body))
		in := *c
		in.Request, in.w, in.attempt = &req, out, &attempt{RequestClaim: claim}
		err = handle(&in)
		returned = true
		if errors.Is(err, port.ErrExists) && in.attempt.exists != nil && in.attempt.exists() {
			// Another attempt at this request made the object in the meantime.
			err = port.ErrRequestRunning
		}
		switch {
		case err == nil:
			answer := domain.StoredAnswer{Status: out.status, Header: out.header, Body: out.body.Bytes()}
			if in.attempt.nothing {
				finish("forget", forget)
				sendStored(c.w, answer)
				break
			}
			finish("store the answer", func(ctx context.Context) error {
				if err := store.AnswerRequest(ctx, claim, answer); err != nil {
					return errors.Join(err, release(ctx)) // so that a repeat finds the object
				}
				return nil
			})
			sendStored(c.w, answer)
		case in.attempt.created || claim.Resumed || errors.Is(toAPIError(c.Request, err), apierr.ErrInternal):
			// The object exists, or may exist.
			finish("release", release)
		default:
			finish("forget", forget)
		}
		return err
	}
}

func sendStored(w http.ResponseWriter, a domain.StoredAnswer) {
	for k, v := range a.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(a.Status)
	_, _ = w.Write(a.Body) // #nosec G705 -- JSON
}

// recorder keeps a response, so that it is stored before it is sent.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) WriteHeader(status int)      { r.status = status }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
