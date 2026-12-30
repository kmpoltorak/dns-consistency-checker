// Package web serves an HTML page and a JSON API around one consistency check.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/kmpoltorak/dns-consistency-checker/internal/output"
)

//go:embed page.html style.css icon.svg
var files embed.FS

var page = template.Must(template.New("page.html").Funcs(template.FuncMap{
	"lower": strings.ToLower,
}).ParseFS(files, "page.html"))

// Types are the record types offered on the page.
var Types = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "PTR", "SRV", "CAA", "SOA"}

// Check runs one check. An error means invalid input, found before any query.
type Check func(ctx context.Context, host, recordType string) (output.Document, error)

// Handler serves the page, the API and a health check. Visitors choose only the name and
// the record type; the resolvers belong to the operator. At most limit checks run at once.
func Handler(check Check, limit int) http.Handler {
	h := &handler{check: check, slots: make(chan struct{}, limit)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.page)
	mux.HandleFunc("GET /api/check", h.api)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.Handle("GET /style.css", http.FileServerFS(files))
	mux.Handle("GET /icon.svg", http.FileServerFS(files))
	return headers(mux)
}

type handler struct {
	check Check
	slots chan struct{}
}

type view struct {
	Host, Type, Error string
	Types             []string
	Doc               *output.Document
}

func (h *handler) page(w http.ResponseWriter, r *http.Request) {
	v := view{Host: r.URL.Query().Get("host"), Type: recordType(r), Types: Types}
	status := http.StatusOK
	if v.Host != "" {
		v.Doc, status, v.Error = h.run(r)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = page.Execute(w, v) // the client went away; the status is already sent
}

func (h *handler) api(w http.ResponseWriter, r *http.Request) {
	doc, status, msg := h.run(r)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if doc == nil {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
		return
	}
	_ = json.NewEncoder(w).Encode(doc)
}

func recordType(r *http.Request) string {
	if t := r.URL.Query().Get("type"); t != "" {
		return strings.ToUpper(t)
	}
	return "A"
}

// run checks the name in the request, or returns an HTTP status and a message.
func (h *handler) run(r *http.Request) (*output.Document, int, string) {
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		return nil, http.StatusTooManyRequests, "too many checks are running; try again in a few seconds"
	}
	doc, err := h.check(r.Context(), r.URL.Query().Get("host"), recordType(r))
	if err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	return &doc, http.StatusOK, ""
}

// headers adds security headers to every response. The page has no scripts.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// Serve listens on addr until ctx is cancelled, then lets running checks finish for a few
// seconds. checkTime is the longest one check can take.
func Serve(ctx context.Context, addr string, h http.Handler, checkTime time.Duration) error {
	srv := &http.Server{
		Addr: addr, Handler: h,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: checkTime + 10*time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(sctx) != nil {
			return srv.Close()
		}
		return nil
	}
}
