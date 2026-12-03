package netx_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/netx"
	"github.com/hunt0x110/rpscan/internal/scope"
)

func targetFor(t *testing.T, rawURL string) scope.Target {
	t.Helper()
	u, err := scope.Normalize(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return scope.Target{
		BaseURL:          u.String(),
		AllowedHosts:     []string{u.Hostname()},
		AllowedPrefixes:  []string{"/"},
		MaxRequests:      8,
		MaxResponseBytes: 4096,
		AllowPassiveScan: true,
	}
}

func newClient(t *testing.T, serverURL string, budget contracts.Budget, allowPrivate bool) *netx.Client {
	t.Helper()
	if budget.MaxRequests == 0 {
		budget.MaxRequests = 8
	}
	if budget.MaxResponseBytes == 0 {
		budget.MaxResponseBytes = 4096
	}
	if budget.MaxRedirects == 0 {
		budget.MaxRedirects = 3
	}
	client, err := netx.New(netx.Options{
		Target:       targetFor(t, serverURL),
		Budget:       budget,
		Policy:       scope.Policy{AllowRedirectsSameHost: true, MaxRedirects: budget.MaxRedirects},
		AllowPrivate: allowPrivate,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestFetchUsesGetAndReturnsBoundedBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		_, _ = io.WriteString(w, strings.Repeat("x", 5000))
	}))
	defer server.Close()

	client := newClient(t, server.URL, contracts.Budget{MaxResponseBytes: 1024}, true)
	res, err := client.Fetch(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Body) != 1024 || res.BytesRead != 1024 {
		t.Fatalf("truncation mismatch: truncated=%v len=%d bytes=%d", res.Truncated, len(res.Body), res.BytesRead)
	}
}

func TestDoRejectsWriteMethodsBeforeNetwork(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{}, true)
	req, err := http.NewRequest(http.MethodPost, server.URL, strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(context.Background(), req); err == nil {
		t.Fatal("POST unexpectedly succeeded")
	}
	if hits.Load() != 0 {
		t.Fatal("POST reached the server")
	}
}

func TestDoAllowsHead(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("method = %s, want HEAD", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{}, true)
	req, err := http.NewRequest(http.MethodHead, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestDoBodyHonorsByteBudget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("y", 5000))
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{MaxResponseBytes: 1024}, true)
	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if len(body) != 1024 {
		t.Fatalf("Do body length = %d, want 1024", len(body))
	}
	if client.Bytes() != 1024 {
		t.Fatalf("Bytes() = %d, want 1024", client.Bytes())
	}
}

func TestRedirectCountsAgainstRequestBudget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{MaxRequests: 2, MaxRedirects: 2}, true)
	if _, err := client.Fetch(context.Background(), server.URL+"/start"); err != nil {
		t.Fatal(err)
	}
	if got := client.Requests(); got != 2 {
		t.Fatalf("Requests() = %d, want 2 (redirect included)", got)
	}
}

func TestRedirectOutsideScopeIsBlocked(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://outside.invalid/", http.StatusFound)
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{}, true)
	_, err := client.Fetch(context.Background(), server.URL)
	if err == nil {
		t.Fatal("external redirect unexpectedly succeeded")
	}
	var violation *scope.Violation
	if !errors.As(err, &violation) {
		t.Fatalf("error = %v, want scope violation", err)
	}
}

func TestRedirectLoopIsDetected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/a", http.StatusFound)
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{}, true)
	_, err := client.Fetch(context.Background(), server.URL+"/a")
	if err == nil || !strings.Contains(err.Error(), "loop") {
		t.Fatalf("Fetch() error = %v, want redirect loop error", err)
	}
}

func TestZeroRedirectBudgetDisablesRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "final")
	}))
	defer server.Close()
	client, err := netx.New(netx.Options{
		Target: targetFor(t, server.URL),
		Budget: contracts.Budget{MaxRequests: 2, MaxResponseBytes: 4096, MaxRedirects: 0, RequestTimeout: time.Second},
		Policy: scope.Policy{AllowRedirectsSameHost: true, MaxRedirects: 0}, AllowPrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Fetch(context.Background(), server.URL); err == nil {
		t.Fatal("redirect succeeded with a zero redirect budget")
	}
}

func TestPerRequestTimeoutAppliesWithoutParentDeadline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, "late")
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{RequestTimeout: 50 * time.Millisecond}, true)
	start := time.Now()
	if _, err := client.Fetch(context.Background(), server.URL); err == nil {
		t.Fatal("request succeeded despite per-request timeout")
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("per-request timeout was not enforced promptly: %s", elapsed)
	}
}

func TestPerRequestBodyTimeoutWithoutParentDeadline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, "late body")
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{
		RequestTimeout: 50 * time.Millisecond, TotalTimeout: 5 * time.Second,
	}, true)
	start := time.Now()
	if _, err := client.Fetch(context.Background(), server.URL); err == nil {
		t.Fatal("body read succeeded despite per-request timeout")
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("per-request timeout was not enforced for the body: %s", elapsed)
	}
}

func TestPrivateTargetIsBlockedUnlessExplicitlyAllowed(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{}, false)
	if _, err := client.Fetch(context.Background(), server.URL); err == nil {
		t.Fatal("loopback target unexpectedly reached without lab opt-in")
	}
	if hits.Load() != 0 {
		t.Fatal("request reached a private target")
	}
}

func TestHostnameResolvingToPrivateIPIsBlocked(t *testing.T) {
	if _, err := net.ResolveIPAddr("ip", "localhost"); err != nil {
		t.Skip("localhost does not resolve")
	}
	client, err := netx.New(netx.Options{
		Target: scope.Target{BaseURL: "http://localhost:9/", AllowedHosts: []string{"localhost"}, AllowedPrefixes: []string{"/"}, MaxRequests: 1, MaxResponseBytes: 4096},
		Budget: contracts.Budget{MaxRequests: 1, MaxResponseBytes: 4096, RequestTimeout: time.Second},
		Policy: scope.Policy{AllowRedirectsSameHost: true, MaxRedirects: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Fetch(context.Background(), "http://localhost:9/"); err == nil {
		t.Fatal("private DNS result unexpectedly allowed")
	}
}

func TestTimeoutAndCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{RequestTimeout: 50 * time.Millisecond}, true)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := client.Fetch(ctx, server.URL)
	if err == nil {
		t.Fatal("timeout unexpectedly succeeded")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
}

func TestInvalidTLSCertificateIsRejected(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{RequestTimeout: 2 * time.Second}, true)
	if _, err := client.Fetch(context.Background(), server.URL); err == nil {
		t.Fatal("self-signed TLS certificate unexpectedly accepted")
	}
}

func TestRequestBudgetIsHardLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	client := newClient(t, server.URL, contracts.Budget{MaxRequests: 1}, true)
	if _, err := client.Fetch(context.Background(), server.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Fetch(context.Background(), server.URL); !errors.Is(err, netx.ErrBudgetExhausted) {
		t.Fatalf("second Fetch error = %v, want ErrBudgetExhausted", err)
	}
}
