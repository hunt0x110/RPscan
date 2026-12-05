package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client errors callers can branch on.
var (
	ErrUnauthorized   = errors.New("connector: the site rejected the token")
	ErrForbidden      = errors.New("connector: the site denied this connector request")
	ErrInsecureOrigin = errors.New("connector: HTTPS is required for remote sites")
	ErrBadResponse    = errors.New("connector: unexpected response from the connector plugin")
	ErrTooLarge       = errors.New("connector: connector response exceeded the size limit")
)

// DefaultMaxResponse is the hard cap for connector payloads (2 MiB).
const DefaultMaxResponse = 2 * 1024 * 1024

// Client is a minimal read-only connector client.
type Client struct {
	site        *url.URL
	token       string
	http        *http.Client
	maxResponse int64
}

// ParseSite parses and validates a site URL.
func ParseSite(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("connector: invalid site URL %q", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
	default:
		return nil, fmt.Errorf("connector: unsupported scheme %q", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

// New builds a client. Plain HTTP is accepted only for loopback hosts so a
// local WordPress lab works without TLS while remote sites must use HTTPS.
func New(site, token string, allowLoopbackHTTP bool) (*Client, error) {
	u, err := ParseSite(site)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "http" && !(allowLoopbackHTTP && isLoopback(u.Hostname())) {
		return nil, fmt.Errorf("%w: %s", ErrInsecureOrigin, u.Hostname())
	}
	if err := ValidateTokenShape(token); err != nil {
		return nil, err
	}
	return &Client{
		site:        u,
		token:       strings.TrimSpace(token),
		maxResponse: DefaultMaxResponse,
		http:        &http.Client{Timeout: 20 * time.Second},
	}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// PingResult is the connector handshake payload.
type PingResult struct {
	PluginVersion string `json:"plugin_version"`
	WordPress     string `json:"wordpress_version"`
	PHP           string `json:"php_version"`
	SiteURL       string `json:"site_url"`
	ReadOnly      bool   `json:"read_only"`
	ServerTime    string `json:"server_time"`
}

// Component is one installed plugin or theme as reported by WordPress.
type Component struct {
	Type            string `json:"type"`
	Slug            string `json:"slug"`
	Name            string `json:"name"`
	Version         string `json:"version"`
	Active          bool   `json:"active"`
	UpdateAvailable bool   `json:"update_available"`
}

// Inventory is the site's own component inventory.
type Inventory struct {
	WordPressVersion string      `json:"wordpress_version"`
	PHPVersion       string      `json:"php_version"`
	Server           string      `json:"server"`
	Plugins          []Component `json:"plugins"`
	Themes           []Component `json:"themes"`
	GeneratedAt      string      `json:"generated_at"`
	Limitations      []string    `json:"limitations"`
}

// Check is one read-only configuration observation with its evidence.
type Check struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Status      string `json:"status"`
	Title       string `json:"title"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation,omitempty"`
	Confidence  string `json:"confidence"`
}

// Checks is the set of configuration observations the plugin can make.
type Checks struct {
	GeneratedAt string   `json:"generated_at"`
	Checks      []Check  `json:"checks"`
	Limitations []string `json:"limitations"`
}

// ScanPlugin is the plugin identity block of a dashboard scan payload.
type ScanPlugin struct {
	PluginVersion    string `json:"plugin_version"`
	WordPressVersion string `json:"wordpress_version"`
	ReadOnly         bool   `json:"read_only"`
}

// ScanReport is the last dashboard scan as the plugin stores it. The scan
// document itself is kept as raw JSON so the CLI never reshapes evidence.
type ScanReport struct {
	Scan       json.RawMessage `json:"scan"`
	Inventory  Inventory       `json:"inventory"`
	Plugin     ScanPlugin      `json:"plugin"`
	ServerTime string          `json:"server_time"`
}

// ScanCounts summarises the scan document without changing it.
type ScanCounts struct {
	Total    int            `json:"total"`
	Status   string         `json:"status"`
	Mode     string         `json:"mode"`
	ScanID   string         `json:"scan_id"`
	Summary  map[string]int `json:"summary"`
	Severity map[string]int `json:"severity"`
}

// Summarize extracts the counters a CI job needs. Unknown shapes yield zeros.
func (r ScanReport) Summarize() ScanCounts {
	out := ScanCounts{Summary: map[string]int{}, Severity: map[string]int{}}
	var doc struct {
		ScanID   string         `json:"scan_id"`
		Status   string         `json:"status"`
		Mode     string         `json:"mode"`
		Total    int            `json:"total"`
		Summary  map[string]int `json:"summary"`
		Severity map[string]int `json:"severity"`
	}
	if err := json.Unmarshal(r.Scan, &doc); err != nil {
		return out
	}
	out.ScanID, out.Status, out.Mode, out.Total = doc.ScanID, doc.Status, doc.Mode, doc.Total
	if doc.Summary != nil {
		out.Summary = doc.Summary
	}
	if doc.Severity != nil {
		out.Severity = doc.Severity
	}
	return out
}

// Scan fetches the last dashboard scan (read-only).
func (c *Client) Scan(ctx context.Context) (ScanReport, error) {
	var out ScanReport
	err := c.get(ctx, "scan", &out)
	return out, err
}

func (c *Client) endpoint(path string) string {
	return c.site.String() + "/wp-json/rpscan/v1/" + path
}

// Ping verifies the pairing and returns plugin/site identity.
func (c *Client) Ping(ctx context.Context) (PingResult, error) {
	var out PingResult
	err := c.get(ctx, "ping", &out)
	return out, err
}

// Inventory fetches the read-only component inventory.
func (c *Client) Inventory(ctx context.Context) (Inventory, error) {
	var out Inventory
	err := c.get(ctx, "inventory", &out)
	return out, err
}

// Checks fetches the read-only configuration checks.
func (c *Client) Checks(ctx context.Context) (Checks, error) {
	var out Checks
	err := c.get(ctx, "checks", &out)
	return out, err
}

func (c *Client) get(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint(path), nil)
	if err != nil {
		return fmt.Errorf("connector: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("connector: request cancelled: %v", ctx.Err())
		}
		return fmt.Errorf("connector: request failed: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusTooManyRequests:
		return fmt.Errorf("%w: plugin rate limit reached (HTTP 429)", ErrBadResponse)
	default:
		return fmt.Errorf("%w: HTTP %d", ErrBadResponse, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponse+1))
	if err != nil {
		return fmt.Errorf("connector: read body: %w", err)
	}
	if int64(len(data)) > c.maxResponse {
		return ErrTooLarge
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("%w: body is not valid JSON", ErrBadResponse)
	}
	return nil
}
