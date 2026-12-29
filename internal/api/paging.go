package api

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/domain"
)

const (
	maxPage     = 500
	defaultPage = 100 // if there is only a cursor
)

// paged returns the page that the request asks for, and links to the next one, or the whole list in its own order
// if it asks for none. key gives each object a different string, by which pages are sorted. A page starts after the
// key in the cursor, so it does not matter whether that object still exists. The cursor also has the path of its list,
// because other lists sort by other keys.
func paged[T any](c *call, list []T, key func(*T) string) ([]T, error) {
	query := c.URL.Query()
	if !query.Has("limit") && !query.Has("cursor") {
		return list, nil
	}
	limit, after := defaultPage, ""
	if query.Has("limit") {
		var err error
		if limit, err = strconv.Atoi(query.Get("limit")); err != nil || limit < 1 || limit > maxPage {
			return nil, domain.InvalidError("limit must be between 1 and " + strconv.Itoa(maxPage))
		}
	}
	if query.Has("cursor") {
		b, err := base64.RawURLEncoding.DecodeString(query.Get("cursor"))
		var ok bool
		if after, ok = strings.CutPrefix(string(b), c.URL.Path+"\n"); err != nil || !ok || after == "" {
			return nil, domain.InvalidError("cursor must come from the Link header of a page of this list")
		}
	}
	type item struct {
		key   string
		value *T
	}
	var rest []item
	for i := range list {
		if k := key(&list[i]); k > after {
			rest = append(rest, item{k, &list[i]})
		}
	}
	slices.SortFunc(rest, func(a, b item) int { return strings.Compare(a.key, b.key) })
	if len(rest) > limit {
		rest = rest[:limit]
		query.Set("limit", strconv.Itoa(limit))
		query.Set("cursor", base64.RawURLEncoding.EncodeToString([]byte(c.URL.Path+"\n"+rest[limit-1].key)))
		next := url.URL{Path: c.URL.Path, RawPath: c.URL.RawPath, RawQuery: query.Encode()}
		c.w.Header().Set("Link", "<"+next.String()+`>; rel="next"`)
	}
	return mapSlice(rest, func(i item) T { return *i.value }), nil
}

const (
	secondsOffset = 1 << 40 // makes the seconds of every time that can be stored positive
	lastNano      = 999_999_999
)

// oldestFirst and newestFirst return page keys for objects with the given time, which can be the same for several.
func oldestFirst(t time.Time, id string) string {
	return fmt.Sprintf("%020d%09d%s", secondsOffset+t.Unix(), t.Nanosecond(), id)
}

func newestFirst(t time.Time, id string) string {
	return fmt.Sprintf("%020d%09d%s", secondsOffset-t.Unix(), lastNano-t.Nanosecond(), id)
}

// highestFirst is for sequence numbers.
func highestFirst(n int64, id string) string {
	return fmt.Sprintf("%020d%s", secondsOffset-n, id)
}

// byName needs the ID because of older certificates that share a name, and zones of the same domain.
func byName(name string, id uuid.UUID) string { return name + "\x00" + id.String() }

// only applies a filter to a list if the request has the parameter.
func only[T any](c *call, param string, list []T, value func(*T) string) []T {
	query := c.URL.Query()
	if !query.Has(param) {
		return list
	}
	want := query.Get(param)
	return slices.DeleteFunc(list, func(v T) bool { return value(&v) != want })
}
