package web

import "testing"

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/web/api-keys?x=1":    "/web/api-keys?x=1",
		"":                     "/",
		"https://evil.example": "/",
		"//evil.example":       "/",
		"/\\evil.example":      "/",
		"/\t/evil.example":     "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
