// Package netx is the only package allowed to make HTTP requests to a scan
// target. It enforces method, scope, DNS, redirect, size and time policy.
package netx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/scope"
)

// Defaults from MVP-SPEC section 14.
const (
	DefaultMaxRequests      = 24
	DefaultMaxResponseBytes = 2 * 1024 * 1024
	DefaultMaxRedirects     = 3
	DefaultRequestTimeout   = 10 * time.Second
	DefaultTotalTimeout     = 120 * time.Second
	DefaultConcurrency      = 4

	hardMaxRequests      = 100
	hardMaxResponseBytes = 8 * 1024 * 1024
	hardMaxRedirects     = 5
	hardMaxConcurrency   = 8
	excerptLimit         = 4 * 1024
)

var (
	ErrBudgetExhausted = errors.New("request budget exhausted")
	ErrBodyLimit       = errors.New("response exceeded the byte budget; body truncated")
)

// Options configure a scoped client.
type Options struct {
	Target       scope.Target
	Budget       contracts.Budget
	Policy       scope.Policy
	AllowPrivate bool
	UserAgent    string
	// Transport overrides the default transport (tests only). Scope checks in
	// Fetch/Do and redirect validation still apply.
	Transport http.RoundTripper
	Resolver  *net.Resolver
	Now       func() time.Time
}

// Client is a scoped HTTP client bound to one target.
type Client struct {
	target       scope.Target
	budget       contracts.Budget
	policy       scope.Policy
	allowPrivate bool
	ua           string
	client       *http.Client
	resolver     *net.Resolver
	now          func() time.Time

	mu       sync.Mutex
	requests int
	bytes    int64
	sem      chan struct{}
}

// DefaultBudget clamps the requested budget to hard limits.
func DefaultBudget(b contracts.Budget) contracts.Budget {
	if b.MaxRequests <= 0 {
		b.MaxRequests = DefaultMaxRequests
	}
	if b.MaxRequests > hardMaxRequests {
		b.MaxRequests = hardMaxRequests
	}
	if b.MaxResponseBytes <= 0 {
		b.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if b.MaxResponseBytes > hardMaxResponseBytes {
		b.MaxResponseBytes = hardMaxResponseBytes
	}
	// A zero value is an explicit deny: scope max_redirects=0 must not be
	// silently upgraded to the default. Negative values request the default.
	if b.MaxRedirects < 0 {
		b.MaxRedirects = DefaultMaxRedirects
	}
	if b.MaxRedirects > hardMaxRedirects {
		b.MaxRedirects = hardMaxRedirects
	}
	if b.RequestTimeout <= 0 {
		b.RequestTimeout = DefaultRequestTimeout
	}
	if b.TotalTimeout <= 0 {
		b.TotalTimeout = DefaultTotalTimeout
	}
	if b.MaxConcurrency <= 0 {
		b.MaxConcurrency = DefaultConcurrency
	}
	if b.MaxConcurrency > hardMaxConcurrency {
		b.MaxConcurrency = hardMaxConcurrency
	}
	return b
}

func New(opts Options) (*Client, error) {
	if opts.Target.BaseURL == "" {
		return nil, errors.New("netx: target base URL is required")
	}
	budget := DefaultBudget(opts.Budget)
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = "RPscan/0.1 (+https://github.com/hunt0x110)"
	}
	c := &Client{
		target:       opts.Target,
		budget:       budget,
		policy:       opts.Policy,
		allowPrivate: opts.AllowPrivate,
		ua:           ua,
		resolver:     resolver,
		now:          now,
		sem:          make(chan struct{}, budget.MaxConcurrency),
	}
	transport := opts.Transport
	if transport == nil {
		d := &dialer{
			resolver:     resolver,
			allowPrivate: opts.AllowPrivate,
			allowedHosts: opts.Target.AllowedHosts,
			inner:        &net.Dialer{Timeout: budget.RequestTimeout, KeepAlive: 30 * time.Second},
		}
		transport = &http.Transport{
			Proxy:                 nil, // never inherit proxy env for target traffic
			DialContext:           d.DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   budget.RequestTimeout,
			ResponseHeaderTimeout: budget.RequestTimeout,
			ExpectContinueTimeout: time.Second,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		}
	}
	c.client = &http.Client{
		Transport:     transport,
		CheckRedirect: c.checkRedirect,
		Timeout:       0, // per-request context controls the timeout
	}
	return c, nil
}

// Requests returns the number of target requests started.
func (c *Client) Requests() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requests
}

// Bytes returns the number of response bytes read from the target.
func (c *Client) Bytes() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes
}

// Do implements contracts.ScopedHTTP.
func (c *Client) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("netx: nil request")
	}
	if err := c.authorize(req.Method, req.URL.String()); err != nil {
		return nil, err
	}
	if err := c.reserve(ctx); err != nil {
		return nil, err
	}
	opCtx, opCancel := c.totalContext(ctx)
	defer opCancel()
	rctx, cancel := c.requestContext(opCtx)
	defer cancel()

	r := req.Clone(rctx)
	r.Header.Set("User-Agent", c.ua)
	r.Header.Del("Authorization")
	r.Header.Del("Cookie")
	resp, err := c.client.Do(r)
	if err != nil {
		c.release()
		return nil, wrapTransportError(err)
	}
	resp.Body = &scopedBody{
		ReadCloser: resp.Body,
		remaining:  c.budget.MaxResponseBytes,
		client:     c,
	}
	return resp, nil
}

// scopedBody enforces the byte budget for callers of Do, counts what was read
// and returns the concurrency slot when the caller closes the body.
type scopedBody struct {
	io.ReadCloser
	once      sync.Once
	client    *Client
	remaining int64
}

func (b *scopedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.remaining -= int64(n)
		b.client.mu.Lock()
		b.client.bytes += int64(n)
		b.client.mu.Unlock()
	}
	return n, err
}

func (b *scopedBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.client.release)
	return err
}

// Fetch performs a GET and returns a bounded, fully read result.
func (c *Client) Fetch(ctx context.Context, rawURL string) (*contracts.FetchResult, error) {
	if err := c.authorize(http.MethodGet, rawURL); err != nil {
		return nil, err
	}
	if err := c.reserve(ctx); err != nil {
		return nil, err
	}
	opCtx, opCancel := c.totalContext(ctx)
	defer opCancel()
	rctx, cancel := c.requestContext(opCtx)
	defer cancel()

	req, err := http.NewRequestWithContext(rctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("netx: build request: %w", err)
	}
	req.Header.Set("User-Agent", c.ua)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")

	defer c.release()
	start := c.now()
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, wrapTransportError(err)
	}
	defer resp.Body.Close()

	limit := c.budget.MaxResponseBytes
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if rerr != nil && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("netx: read body: %w", wrapTransportError(rerr))
	}
	truncated := int64(len(body)) > limit
	if truncated {
		body = body[:limit]
	}
	c.mu.Lock()
	c.bytes += int64(len(body))
	c.mu.Unlock()

	result := &contracts.FetchResult{
		URL:       resp.Request.URL.String(),
		Status:    resp.StatusCode,
		Headers:   resp.Header,
		Body:      body,
		Truncated: truncated,
		BytesRead: int64(len(body)),
		Duration:  c.now().Sub(start),
	}
	if resp.TLS != nil {
		result.TLS = tlsInfo(resp.TLS)
	}
	return result, nil
}

func (c *Client) authorize(method string, rawURL string) error {
	if method != http.MethodGet && method != http.MethodHead {
		return scope.Violationf("method_not_allowed", "method %s is not allowed; RPscan sends GET/HEAD only", method)
	}
	u, err := scope.Normalize(rawURL)
	if err != nil {
		if v, ok := err.(*scope.Violation); ok {
			return v
		}
		return scope.Violationf("url_invalid", "%v", err)
	}
	return c.target.Authorize(u)
}

func (c *Client) reserve(ctx context.Context) error {
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	c.mu.Lock()
	c.requests++
	n := c.requests
	c.mu.Unlock()
	if n > c.budget.MaxRequests {
		<-c.sem
		c.mu.Lock()
		c.requests--
		c.mu.Unlock()
		return ErrBudgetExhausted
	}
	return nil
}

func (c *Client) release() { <-c.sem }

// totalContext applies the whole-scan deadline when the caller did not provide
// one. The caller's earlier deadline always wins.
func (c *Client) totalContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.budget.TotalTimeout)
}

// requestContext applies the per-request timeout within the total deadline.
func (c *Client) requestContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, c.budget.RequestTimeout)
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if !c.policy.AllowRedirectsSameHost {
		return scope.Violationf("redirect_not_allowed", "redirects are disabled by policy")
	}
	if len(via) >= c.budget.MaxRedirects {
		return scope.Violationf("too_many_redirects", "stopped after %d redirects", len(via))
	}
	origin := via[0].URL
	u, err := scope.Normalize(req.URL.String())
	if err != nil {
		return err
	}
	if err := c.target.Authorize(u); err != nil {
		return err
	}
	if !strings.EqualFold(u.Hostname(), origin.Hostname()) {
		return scope.Violationf("redirect_out_of_scope", "redirect to %s leaves the authorized host", scope.StripQueryValues(u.String()))
	}
	seen := make(map[string]bool, len(via))
	for _, v := range via {
		seen[scope.URLKey(v.URL)] = true
	}
	if seen[scope.URLKey(u)] {
		return scope.Violationf("redirect_loop", "redirect loop detected at %s", scope.StripQueryValues(u.String()))
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return scope.Violationf("method_not_allowed", "redirect attempted method %s", req.Method)
	}
	// A redirect hop is another request to the target and must consume the same
	// budget. The concurrency slot remains held by the original request while
	// net/http follows this hop.
	c.mu.Lock()
	c.requests++
	n := c.requests
	c.mu.Unlock()
	if n > c.budget.MaxRequests {
		return ErrBudgetExhausted
	}
	return nil
}

// wrapTransportError converts dial-time policy failures into scope violations so
// the CLI can exit with the policy exit code, while keeping messages scrubbed.
func wrapTransportError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrBudgetExhausted) {
		return ErrBudgetExhausted
	}
	var v *scope.Violation
	if errors.As(err, &v) {
		return v
	}
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Err != nil {
		if errors.As(uerr.Err, &v) {
			return v
		}
		if strings.Contains(uerr.Err.Error(), "x509") || strings.Contains(uerr.Err.Error(), "certificate") {
			return fmt.Errorf("netx: TLS verification failed: %v", uerr.Err)
		}
		return fmt.Errorf("netx: request failed: %w", uerr.Err)
	}
	return fmt.Errorf("netx: %w", err)
}

func tlsInfo(state *tls.ConnectionState) *contracts.TLSInfo {
	info := &contracts.TLSInfo{
		Version:  tls.VersionName(state.Version),
		Cipher:   tls.CipherSuiteName(state.CipherSuite),
		Server:   state.ServerName,
		Resumed:  state.DidResume,
		Verified: len(state.VerifiedChains) > 0,
	}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		info.Issuer = cert.Issuer.CommonName
		info.NotAfter = cert.NotAfter
	}
	if state.NegotiatedProtocol != "" {
		info.Protocols = []string{state.NegotiatedProtocol}
	}
	return info
}
