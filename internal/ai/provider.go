package ai

import (
	"bytes"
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

// Provider errors that callers can branch on.
var (
	ErrProviderUnavailable = errors.New("ai: provider unavailable")
	ErrModelMissing        = errors.New("ai: configured model is not installed")
	ErrUpstream            = errors.New("ai: provider returned an error")
	ErrResponseTooLarge    = errors.New("ai: provider response exceeded the size limit")
)

// Request is one bounded completion request.
type Request struct {
	System    string
	User      string
	MaxTokens int
}

// Response is the provider's text plus the model actually used.
type Response struct {
	Text  string
	Model string
}

// Availability is the result of a reachability probe. It never downloads a
// model and never sends prompt content.
type Availability struct {
	Provider     string
	BaseURL      string
	Model        string
	Reachable    bool
	ModelPresent bool
	Detail       string
}

// Provider is the single interface API and local models implement, so the
// workflow layer cannot tell them apart.
type Provider interface {
	Name() string
	Available(ctx context.Context) (Availability, error)
	Complete(ctx context.Context, req Request) (Response, error)
}

const (
	maxResponseBytes = 512 * 1024
	probeTimeout     = 10 * time.Second
)

// NewProvider builds the provider described by cfg. It never performs network
// calls; use Available for that.
func NewProvider(cfg Config, apiKey string, client *http.Client) (Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if !cfg.Enabled() {
		return nil, errors.New("ai: provider requested while AI is disabled")
	}
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout()}
	}
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("ai: invalid base_url %q", cfg.BaseURL)
	}
	switch cfg.Provider {
	case ProviderOllamaLocal:
		if !isLoopbackHost(base.Hostname()) {
			return nil, fmt.Errorf("ai: ollama-local requires a loopback base_url, got host %q", base.Hostname())
		}
		return &ollamaProvider{cfg: cfg, base: base, client: client}, nil
	case ProviderOpenAICompatible:
		if base.Scheme == "http" && !isLoopbackHost(base.Hostname()) {
			return nil, errors.New("ai: refusing plain HTTP for a non-loopback provider; use https")
		}
		return &openAICompatible{cfg: cfg, base: base, key: apiKey, client: client}, nil
	default:
		return nil, fmt.Errorf("ai: unsupported provider %q", cfg.Provider)
	}
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// chatPath appends the OpenAI-compatible chat completions path, tolerating a
// base URL with or without the /v1 suffix.
func chatPath(base *url.URL) string {
	p := strings.TrimRight(base.Path, "/")
	if !strings.HasSuffix(p, "/v1") {
		p += "/v1"
	}
	return p + "/chat/completions"
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatBody struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
	MaxTokens   int           `json:"max_tokens"`
	Stream      bool          `json:"stream"`
}

type chatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

func postChat(ctx context.Context, client *http.Client, endpoint string, headers map[string]string, body chatBody) (Response, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return Response{}, fmt.Errorf("ai: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return Response{}, fmt.Errorf("ai: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return Response{}, fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
		}
		return Response{}, fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, maxResponseBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return Response{}, fmt.Errorf("%w: read body: %v", ErrProviderUnavailable, err)
	}
	if len(data) > maxResponseBytes {
		return Response{}, ErrResponseTooLarge
	}
	var parsed chatResponse
	if err := json.Unmarshal(data, &parsed); err != nil {
		return Response{}, fmt.Errorf("%w: HTTP %d returned a non-JSON body", ErrUpstream, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := "no error message"
		if parsed.Error != nil && parsed.Error.Message != "" {
			msg = parsed.Error.Message
		}
		return Response{}, fmt.Errorf("%w: HTTP %d: %s", ErrUpstream, resp.StatusCode, truncateText(msg, 300))
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return Response{}, fmt.Errorf("%w: %s", ErrUpstream, truncateText(parsed.Error.Message, 300))
	}
	if len(parsed.Choices) == 0 {
		return Response{}, fmt.Errorf("%w: empty choices", ErrUpstream)
	}
	text := strings.TrimSpace(parsed.Choices[0].Message.Content)
	if text == "" {
		return Response{}, fmt.Errorf("%w: empty completion", ErrUpstream)
	}
	model := parsed.Model
	if model == "" {
		model = body.Model
	}
	return Response{Text: text, Model: model}, nil
}

type openAICompatible struct {
	cfg    Config
	base   *url.URL
	key    string
	client *http.Client
}

func (p *openAICompatible) Name() string { return ProviderOpenAICompatible }

func (p *openAICompatible) Available(ctx context.Context) (Availability, error) {
	av := Availability{Provider: p.Name(), BaseURL: p.cfg.BaseURL, Model: p.cfg.Model}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, p.cfg.BaseURL+"/models", nil)
	if err != nil {
		return av, err
	}
	p.authorize(req)
	resp, err := p.client.Do(req)
	if err != nil {
		av.Detail = truncateText(err.Error(), 200)
		return av, ErrProviderUnavailable
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		av.Detail = "provider rejected the credential"
		return av, ErrProviderUnavailable
	}
	av.Reachable = true
	av.ModelPresent = true // remote catalogs are not enumerable reliably here
	av.Detail = "endpoint reachable; model availability is confirmed on the first request"
	return av, nil
}

func (p *openAICompatible) authorize(req *http.Request) {
	if p.key != "" {
		req.Header.Set("Authorization", "Bearer "+p.key)
	}
}

func (p *openAICompatible) Complete(ctx context.Context, req Request) (Response, error) {
	body := chatBody{
		Model:       p.cfg.Model,
		Temperature: 0,
		MaxTokens:   clampTokens(req.MaxTokens, p.cfg.MaxOutputTokens),
		Messages: []chatMessage{
			{Role: "system", Content: req.System},
			{Role: "user", Content: req.User},
		},
	}
	headers := map[string]string{}
	if p.key != "" {
		headers["Authorization"] = "Bearer " + p.key
	}
	return postChat(ctx, p.client, p.cfg.BaseURL+chatPath(p.base), headers, body)
}

type ollamaProvider struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

func (p *ollamaProvider) Name() string { return ProviderOllamaLocal }

type ollamaTags struct {
	Models []struct {
		Name  string `json:"name"`
		Model string `json:"model"`
	} `json:"models"`
}

func (p *ollamaProvider) Available(ctx context.Context) (Availability, error) {
	av := Availability{Provider: p.Name(), BaseURL: p.cfg.BaseURL, Model: p.cfg.Model}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, p.cfg.BaseURL+"/api/tags", nil)
	if err != nil {
		return av, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		av.Detail = "local Ollama API is not reachable; start it with `ollama serve`"
		return av, ErrProviderUnavailable
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return av, fmt.Errorf("%w: read tags: %v", ErrProviderUnavailable, err)
	}
	if resp.StatusCode != http.StatusOK {
		av.Detail = fmt.Sprintf("Ollama /api/tags returned HTTP %d", resp.StatusCode)
		return av, ErrProviderUnavailable
	}
	av.Reachable = true
	var tags ollamaTags
	if err := json.Unmarshal(data, &tags); err != nil {
		av.Detail = "Ollama /api/tags returned an unexpected body"
		return av, ErrProviderUnavailable
	}
	for _, m := range tags.Models {
		name := m.Name
		if name == "" {
			name = m.Model
		}
		if matchesModel(name, p.cfg.Model) {
			av.ModelPresent = true
			break
		}
	}
	if !av.ModelPresent {
		av.Detail = fmt.Sprintf("model %q is not installed locally; install it yourself with `ollama pull %s` (RPscan never downloads models)", p.cfg.Model, p.cfg.Model)
		return av, ErrModelMissing
	}
	av.Detail = "local model is available"
	return av, nil
}

func (p *ollamaProvider) Complete(ctx context.Context, req Request) (Response, error) {
	body := chatBody{
		Model:       p.cfg.Model,
		Temperature: 0,
		MaxTokens:   clampTokens(req.MaxTokens, p.cfg.MaxOutputTokens),
		Messages: []chatMessage{
			{Role: "system", Content: req.System},
			{Role: "user", Content: req.User},
		},
	}
	return postChat(ctx, p.client, p.cfg.BaseURL+"/v1/chat/completions", nil, body)
}

func matchesModel(installed, want string) bool {
	trim := func(s string) string { return strings.TrimSuffix(strings.TrimSpace(s), ":latest") }
	if trim(installed) == trim(want) {
		return true
	}
	return strings.HasPrefix(trim(installed), trim(want)+":")
}

func clampTokens(requested, ceiling int) int {
	if requested <= 0 || requested > ceiling {
		return ceiling
	}
	return requested
}

func truncateText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
