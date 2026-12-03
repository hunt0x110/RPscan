package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTokenShapeAndFingerprint(t *testing.T) {
	tok, err := GenerateToken()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if err := ValidateTokenShape(tok); err != nil {
		t.Fatalf("generated token rejected: %v", err)
	}
	if len(tok) < 40 {
		t.Fatalf("token is too short: %d", len(tok))
	}
	fp := Fingerprint(tok)
	if len(fp) != 12 || strings.Contains(tok, fp) {
		t.Fatalf("fingerprint %q must be short and unrelated to the token", fp)
	}
	if Fingerprint(tok) != fp {
		t.Fatalf("fingerprint is not stable")
	}
	for _, bad := range []string{"", "short", strings.Repeat("a", 200), "has spaces in the token value here 1234567890"} {
		if err := ValidateTokenShape(bad); err == nil {
			t.Fatalf("malformed token accepted: %q", bad)
		}
	}
}

func TestStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "connectors.json")
	store := Store{Version: StoreVersion}
	store.Upsert(Pairing{Site: "https://a.example.test", Token: "tok-a", CreatedAt: time.Unix(1, 0)})
	store.Upsert(Pairing{Site: "https://b.example.test/", Token: "tok-b", CreatedAt: time.Unix(2, 0)})
	if err := SaveStore(path, store); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store permissions = %o", info.Mode().Perm())
	}
	loaded, err := LoadStore(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(loaded.Connectors) != 2 {
		t.Fatalf("connectors = %d", len(loaded.Connectors))
	}
	p, err := loaded.Find("https://b.example.test")
	if err != nil || p.Token != "tok-b" {
		t.Fatalf("find: %+v %v", p, err)
	}
	loaded.Upsert(Pairing{Site: "https://b.example.test", Token: "tok-b2"})
	if len(loaded.Connectors) != 2 {
		t.Fatalf("upsert duplicated a site")
	}
	if _, err := loaded.Find("https://a.example.test"); err != nil {
		t.Fatalf("unrelated pairing lost: %v", err)
	}
	if !loaded.Remove("https://a.example.test") {
		t.Fatalf("remove returned false")
	}
	if loaded.Remove("https://a.example.test") {
		t.Fatalf("second remove must be a no-op")
	}
	if _, err := loaded.Find("https://a.example.test"); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("expected ErrTokenNotFound, got %v", err)
	}
}

func TestNewRequiresHTTPSOffLoopback(t *testing.T) {
	tok, _ := GenerateToken()
	if _, err := New("http://wp.example.test", tok, false); !errors.Is(err, ErrInsecureOrigin) {
		t.Fatalf("expected ErrInsecureOrigin, got %v", err)
	}
	if _, err := New("http://127.0.0.1:8080", tok, false); !errors.Is(err, ErrInsecureOrigin) {
		t.Fatalf("loopback http requires explicit opt-in, got %v", err)
	}
	if _, err := New("http://127.0.0.1:8080", tok, true); err != nil {
		t.Fatalf("loopback opt-in rejected: %v", err)
	}
	if _, err := New("https://wp.example.test", tok, false); err != nil {
		t.Fatalf("https rejected: %v", err)
	}
}

func TestClientSendsBearerAndParsesInventory(t *testing.T) {
	tok, _ := GenerateToken()
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(Inventory{
			WordPressVersion: "6.7.1",
			PHPVersion:       "8.3",
			Plugins:          []Component{{Type: "plugin", Slug: "akismet", Version: "5.3", Active: true}},
			Limitations:      []string{"read-only"},
		})
	}))
	defer srv.Close()
	c, err := New(srv.URL, tok, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	c.http = srv.Client()
	inv, err := c.Inventory(context.Background())
	if err != nil {
		t.Fatalf("inventory: %v", err)
	}
	if gotAuth != "Bearer "+tok {
		t.Fatalf("authorization header = %q", gotAuth)
	}
	if gotPath != "/wp-json/rpscan/v1/inventory" {
		t.Fatalf("path = %q", gotPath)
	}
	if inv.WordPressVersion != "6.7.1" || len(inv.Plugins) != 1 {
		t.Fatalf("unexpected inventory: %+v", inv)
	}
}

func TestClientErrorMapping(t *testing.T) {
	tok, _ := GenerateToken()
	cases := []struct {
		name    string
		status  int
		body    string
		wantErr error
	}{
		{"unauthorized", http.StatusUnauthorized, `{}`, ErrUnauthorized},
		{"forbidden", http.StatusForbidden, `{}`, ErrForbidden},
		{"rate limited", http.StatusTooManyRequests, `{}`, ErrBadResponse},
		{"server error", http.StatusInternalServerError, `{}`, ErrBadResponse},
		{"invalid json", http.StatusOK, `not json`, ErrBadResponse},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		c, err := New(srv.URL, tok, true)
		if err != nil {
			t.Fatalf("%s: new: %v", tc.name, err)
		}
		c.http = srv.Client()
		_, err = c.Ping(context.Background())
		srv.Close()
		if !errors.Is(err, tc.wantErr) {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestClientRejectsOversizedBody(t *testing.T) {
	tok, _ := GenerateToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"checks":[],"limitations":["` + strings.Repeat("A", 4096) + `"]}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, tok, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	c.http = srv.Client()
	c.maxResponse = 1024
	if _, err := c.Checks(context.Background()); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
}
