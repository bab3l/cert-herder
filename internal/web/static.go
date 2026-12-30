package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"net/http"
	"path"
	"time"

	"github.com/go-chi/chi/v5"
)

//go:embed static/app.css static/icon.svg static/htmx-2.0.11.min.js static/app.js
var staticFiles embed.FS

const (
	htmxFile = "/web/static/htmx-2.0.11.min.js"
	appFile  = "/web/static/app.js"
	// htmxConfig turns off what the Content-Security-Policy forbids, and the copies of pages that htmx would
	// otherwise keep in the browser's storage.
	htmxConfig = `{"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false,"historyCacheSize":0,"refreshOnHistoryMiss":true,"selfRequestsOnly":true}`
)

// serveStatic serves the embedded files, which are the same for everyone.
func serveStatic(w http.ResponseWriter, r *http.Request) {
	name := path.Base(chi.URLParam(r, "file"))
	b, err := staticFiles.ReadFile("static/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	sum := sha256.Sum256(b)
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
	w.Header().Set("Cache-Control", "no-cache") // use the copy only after asking whether it is current
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(b))
}
