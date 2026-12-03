// Package wordpressorg reads plugin directory metadata. It is explicitly not a
// vulnerability source: the directory version is not the installed version and
// says nothing about advisories.
package wordpressorg

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const DefaultBaseURL = "https://api.wordpress.org/plugins/info/1.2/"

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}$`)

// Info is directory metadata for one plugin slug.
type Info struct {
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	LastUpdated   string `json:"last_updated,omitempty"`
	ActiveInstall int    `json:"active_installs,omitempty"`
	RequiresWP    string `json:"requires,omitempty"`
	Tested        string `json:"tested,omitempty"`
	RetrievedAt   string `json:"retrieved_at"`
	SourceURL     string `json:"source_url"`
}

type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

type Client struct {
	BaseURL   string
	HTTP      Doer
	Now       func() time.Time
	UserAgent string
	Enabled_  bool
}

func New() *Client {
	return &Client{
		BaseURL:   DefaultBaseURL,
		HTTP:      &http.Client{Timeout: 15 * time.Second},
		Now:       time.Now,
		UserAgent: "RPscan/0.1 (+https://github.com/hunt0x110)",
		Enabled_:  true,
	}
}

func (c *Client) Name() string  { return "wordpress.org" }
func (c *Client) Enabled() bool { return c.Enabled_ }

// InfoURL builds the documented plugin_information request with strict URL
// encoding of the slug.
func (c *Client) InfoURL(slug string) (string, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if !slugRe.MatchString(slug) {
		return "", fmt.Errorf("wordpress.org: invalid plugin slug %q", slug)
	}
	base, err := url.Parse(strings.TrimSuffix(c.BaseURL, "/") + "/")
	if err != nil {
		return "", err
	}
	q := base.Query()
	q.Set("action", "plugin_information")
	q.Set("request[slug]", slug)
	base.RawQuery = q.Encode()
	return base.String(), nil
}

func (c *Client) PluginInfo(ctx context.Context, slug string) (Info, error) {
	u, err := c.InfoURL(slug)
	if err != nil {
		return Info{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Info{}, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "application/json")
	doer := c.HTTP
	if doer == nil {
		doer = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := doer.Do(req)
	if err != nil {
		return Info{}, fmt.Errorf("wordpress.org: request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return Info{}, fmt.Errorf("wordpress.org: reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return Info{}, fmt.Errorf("wordpress.org: HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Name          string `json:"name"`
		Version       string `json:"version"`
		LastUpdated   string `json:"last_updated"`
		ActiveInstall int    `json:"active_installs"`
		Requires      string `json:"requires"`
		Tested        string `json:"tested"`
		Error         string `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return Info{}, fmt.Errorf("wordpress.org: invalid JSON: %w", err)
	}
	if payload.Error != "" {
		return Info{}, fmt.Errorf("wordpress.org: %s", payload.Error)
	}
	return Info{
		Slug:          slug,
		Name:          payload.Name,
		Version:       payload.Version,
		LastUpdated:   payload.LastUpdated,
		ActiveInstall: payload.ActiveInstall,
		RequiresWP:    payload.Requires,
		Tested:        payload.Tested,
		RetrievedAt:   c.Now().UTC().Format(time.RFC3339),
		SourceURL:     u,
	}, nil
}
