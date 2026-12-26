package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/cert-herder/cert-herder/internal/port"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/pgc"
	"github.com/cert-herder/cert-herder/internal/store/sql/sqlcgen/sqlitec"
)

const (
	// http01TokenTTL bounds tokens left behind by a crash; validation takes minutes at most.
	http01TokenTTL = 24 * time.Hour
	// maxHTTP01Token is well above any CA's token length. The lookup is open to everyone.
	maxHTTP01Token = 256
)

// HTTP01Tokens stores HTTP-01 answers in the database, so that any replica can give them.
type HTTP01Tokens struct{ s *Store }

// HTTP01Tokens returns the token store that shares this database.
func (s *Store) HTTP01Tokens() *HTTP01Tokens { return &HTTP01Tokens{s: s} }

var _ port.HTTP01TokenStore = (*HTTP01Tokens)(nil)

func (h *HTTP01Tokens) Put(ctx context.Context, token, keyAuth string) error {
	now := time.Now()
	p := sqlitec.PutHTTP01TokenParams{Token: token, KeyAuth: keyAuth, CreatedAt: now.UnixMilli()}
	old := now.Add(-http01TokenTTL).UnixMilli()
	if h.s.sqlite() {
		return errors.Join(h.s.qs.DeleteOldHTTP01Tokens(ctx, old), h.s.qs.PutHTTP01Token(ctx, p))
	}
	return errors.Join(h.s.qp.DeleteOldHTTP01Tokens(ctx, old), h.s.qp.PutHTTP01Token(ctx, pgc.PutHTTP01TokenParams(p)))
}

func (h *HTTP01Tokens) Get(ctx context.Context, token string) (string, bool) {
	if len(token) > maxHTTP01Token {
		return "", false
	}
	var v string
	var err error
	if h.s.sqlite() {
		v, err = h.s.qs.GetHTTP01Token(ctx, token)
	} else {
		v, err = h.s.qp.GetHTTP01Token(ctx, token)
	}
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) && ctx.Err() == nil {
			slog.Error("read HTTP-01 token", "error", err)
		}
		return "", false
	}
	return v, true
}

func (h *HTTP01Tokens) Delete(ctx context.Context, token string) error {
	if h.s.sqlite() {
		return h.s.qs.DeleteHTTP01Token(ctx, token)
	}
	return h.s.qp.DeleteHTTP01Token(ctx, token)
}
