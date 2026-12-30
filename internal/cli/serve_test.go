package cli

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/kmpoltorak/dns-consistency-checker/internal/config"
	"github.com/kmpoltorak/dns-consistency-checker/internal/output"
	"github.com/kmpoltorak/dns-consistency-checker/internal/testdns"
	"github.com/kmpoltorak/dns-consistency-checker/internal/web"
)

func noEnv(string) string { return "" }

func webServer(t *testing.T, limit int, servers ...string) *httptest.Server {
	t.Helper()
	in := config.Input{Servers: servers, Set: map[string]bool{}}
	run, _, err := serveCheck(in, noEnv, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(web.Handler(run, limit))
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, u string) (int, string, http.Header) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b), resp.Header
}

func TestIntegrationServeReportsAnswers(t *testing.T) {
	a := testdns.Start(t, aRecords("10.0.0.1"))
	b := testdns.Start(t, aRecords("10.0.0.2"))
	srv := webServer(t, 4, "one="+a.Addr, "two="+b.Addr)

	code, body, _ := get(t, srv.URL+"/api/check?host=example.com&type=a")
	var doc output.Document
	if err := json.Unmarshal([]byte(body), &doc); err != nil || code != http.StatusOK {
		t.Fatalf("code=%d err=%v body=%s", code, err, body)
	}
	if doc.Summary.Status != "INCONSISTENT" || doc.Summary.Successful != 2 {
		t.Fatalf("summary=%+v", doc.Summary)
	}
	code, body, h := get(t, srv.URL+"/?host=example.com&type=A")
	if code != http.StatusOK || !strings.Contains(body, "INCONSISTENT") || !strings.Contains(body, "10.0.0.1") || !strings.Contains(body, "10.0.0.2") {
		t.Fatalf("code=%d body=%s", code, body)
	}
	if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'; style-src 'self'; img-src 'self'") {
		t.Fatalf("headers=%v", h)
	}
	if code, _, h := get(t, srv.URL+"/icon.svg"); code != http.StatusOK || h.Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("icon: code=%d headers=%v", code, h)
	}
}

// The visitor must not be able to choose where the queries go.
func TestIntegrationServeIgnoresResolversFromTheVisitor(t *testing.T) {
	asked := testdns.Start(t, aRecords("10.0.0.1"))
	srv := webServer(t, 4, asked.Addr)
	q := url.Values{"host": {"example.com"}, "server": {"192.0.2.1"}, "servers-file": {"/etc/passwd"}, "config": {"/etc/passwd"}}
	code, body, _ := get(t, srv.URL+"/api/check?"+q.Encode())
	if code != http.StatusOK || !strings.Contains(body, asked.Addr) || strings.Contains(body, "192.0.2.1") {
		t.Fatalf("code=%d body=%s", code, body)
	}
}

func TestIntegrationServeRejectsBadInputWithoutAQuery(t *testing.T) {
	srv := webServer(t, 4, testdns.Start(t, func(*dns.Msg, string) *dns.Msg {
		t.Error("a query was sent for invalid input")
		return nil
	}).Addr)
	for _, q := range []string{"", "host=", "host=bad..name", "host=example.com&type=ANY", "host=example.com&type=%3Cb%3E"} {
		if code, body, _ := get(t, srv.URL+"/api/check?"+q); code != http.StatusBadRequest || !strings.Contains(body, `"error"`) {
			t.Errorf("%q: code=%d body=%s", q, code, body)
		}
	}
	if code, body, _ := get(t, srv.URL+"/?type=%3Cscript%3E&host=%3Cscript%3E"); code != http.StatusBadRequest || strings.Contains(body, "<script>") {
		t.Errorf("code=%d body=%s", code, body)
	}
	if code, body, _ := get(t, srv.URL+"/healthz"); code != http.StatusOK || body != "ok\n" {
		t.Errorf("healthz: %d %q", code, body)
	}
}

func TestServeHidesConfigErrorsFromVisitors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, []byte("servers: [{address: 192.0.2.1}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run, _, err := serveCheck(config.Input{ConfigFile: file, Set: map[string]bool{}}, noEnv, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("servers: secret-detail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t.Context(), "example.com", "A"); err == nil || strings.Contains(err.Error(), file) || strings.Contains(err.Error(), "secret-detail") {
		t.Fatalf("err=%v", err)
	}
}

func TestIntegrationServeLimitsRunningChecks(t *testing.T) {
	started, release := make(chan struct{}, 10), make(chan struct{})
	answer := aRecords("10.0.0.1")
	s := testdns.Start(t, func(m *dns.Msg, network string) *dns.Msg {
		started <- struct{}{}
		<-release
		return answer(m, network)
	})
	srv := webServer(t, 1, s.Addr)
	done := make(chan int)
	go func() {
		resp, err := http.Get(srv.URL + "/api/check?host=example.com")
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	<-started
	second, err := (&http.Client{Timeout: time.Second}).Get(srv.URL + "/api/check?host=example.com")
	close(release)
	if err != nil {
		t.Errorf("the second check was not refused at once: %v", err)
	} else if second.Body.Close(); second.StatusCode != http.StatusTooManyRequests {
		t.Errorf("second check: %d", second.StatusCode)
	}
	if code := <-done; code != http.StatusOK {
		t.Errorf("first check: %d", code)
	}
}

func TestServeStopsWithTheContextAndRejectsBadFlags(t *testing.T) {
	for _, args := range [][]string{{"extra"}, {"--max-checks", "0"}, {"--server", "not an address"}, {"--nope"}} {
		if code, _, stderr := run(t, nil, append([]string{"serve"}, args...)...); code != ExitInvalidInput || stderr == "" {
			t.Errorf("%v: code=%d stderr=%q", args, code, stderr)
		}
	}
	if code, _, _ := run(t, nil, "serve", "--config", "/nonexistent.yaml"); code != ExitConfigError {
		t.Errorf("missing config: code=%d", code)
	}
	if code, out, _ := run(t, nil, "help", "serve"); code != 0 || !strings.Contains(out, "--listen") {
		t.Errorf("help: %d %s", code, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if code := Run(ctx, []string{"serve", "--listen", "127.0.0.1:0"}, io.Discard, io.Discard, noEnv); code != ExitConsistent {
		t.Errorf("stop: code=%d", code)
	}
}
