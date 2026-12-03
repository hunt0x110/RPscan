// Package ai implements the optional AI layer: provider clients, request
// guardrails and report triage. Nothing in this package runs unless the operator
// explicitly configures a non-disabled mode.
package ai

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Mode is the AI execution mode. The zero value is disabled on purpose.
type Mode string

const (
	// ModeDisabled never contacts a provider. This is the default.
	ModeDisabled Mode = "disabled"
	// ModeAssisted lets AI annotate findings. It cannot change their status.
	ModeAssisted Mode = "assisted"
	// ModeBounded lets the job runner request triage without a human in the loop,
	// still inside the job's pre-approved limits.
	ModeBounded Mode = "bounded"
)

// Supported provider names.
const (
	ProviderOpenAICompatible = "openai-compatible"
	ProviderOllamaLocal      = "ollama-local"
	ProviderNone             = "none"
)

// Guardrail bounds. They apply before any request leaves the process.
const (
	DefaultMaxRequests    = 4
	DefaultMaxInputBytes  = 256 * 1024
	DefaultTimeoutSeconds = 60
	DefaultMaxOutputToken = 1024

	HardMaxRequests    = 25
	HardMaxInputBytes  = 1024 * 1024
	HardTimeoutSeconds = 120
	HardMaxOutputToken = 4096
)

// Config is the persisted AI configuration. The API key is never stored here;
// only a path to a file that contains it.
type Config struct {
	Mode            Mode   `json:"mode"`
	Provider        string `json:"provider"`
	BaseURL         string `json:"base_url"`
	Model           string `json:"model"`
	APIKeyFile      string `json:"api_key_file,omitempty"`
	MaxRequests     int    `json:"max_requests"`
	MaxInputBytes   int    `json:"max_input_bytes"`
	TimeoutSeconds  int    `json:"timeout_seconds"`
	MaxOutputTokens int    `json:"max_output_tokens"`
	SendSourceCode  bool   `json:"send_source_code"`
}

// DefaultConfig returns the safe default: AI disabled, no provider, no network.
func DefaultConfig() Config {
	return Config{
		Mode:            ModeDisabled,
		Provider:        ProviderNone,
		MaxRequests:     DefaultMaxRequests,
		MaxInputBytes:   DefaultMaxInputBytes,
		TimeoutSeconds:  DefaultTimeoutSeconds,
		MaxOutputTokens: DefaultMaxOutputToken,
	}
}

// DefaultOllamaConfig is a ready-to-use local configuration that never leaves
// the machine.
func DefaultOllamaConfig(model string) Config {
	cfg := DefaultConfig()
	cfg.Mode = ModeAssisted
	cfg.Provider = ProviderOllamaLocal
	cfg.BaseURL = "http://127.0.0.1:11434"
	cfg.Model = model
	return cfg
}

// ConfigPath resolves the configuration file location.
func ConfigPath(env func(string) string) string {
	if p := strings.TrimSpace(env("RPSCAN_AI_CONFIG")); p != "" {
		return p
	}
	if xdg := strings.TrimSpace(env("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "rpscan", "ai.json")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "rpscan", "ai.json")
	}
	return "rpscan-ai.json"
}

// Load reads the configuration. A missing file yields the disabled default so
// that a fresh install never needs AI.
func Load(path string) (Config, error) {
	cfg := DefaultConfig()
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("ai: read config: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return DefaultConfig(), fmt.Errorf("ai: parse config %s: %w", path, err)
	}
	normalize(&cfg)
	return cfg, cfg.Validate()
}

// Save writes the configuration with owner-only permissions.
func Save(path string, cfg Config) error {
	normalize(&cfg)
	if err := cfg.Validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ai: create config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("ai: encode config: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ai-*.json")
	if err != nil {
		return fmt.Errorf("ai: write config: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("ai: chmod config: %w", err)
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return fmt.Errorf("ai: write config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("ai: sync config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("ai: close config: %w", err)
	}
	return os.Rename(name, path)
}

func normalize(cfg *Config) {
	cfg.Mode = Mode(strings.ToLower(strings.TrimSpace(string(cfg.Mode))))
	if cfg.Mode == "" {
		cfg.Mode = ModeDisabled
	}
	cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	if cfg.Mode == ModeDisabled {
		return
	}
	if cfg.Provider == "" {
		cfg.Provider = ProviderNone
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.Model = strings.TrimSpace(cfg.Model)
	if cfg.MaxRequests == 0 {
		cfg.MaxRequests = DefaultMaxRequests
	}
	if cfg.MaxInputBytes == 0 {
		cfg.MaxInputBytes = DefaultMaxInputBytes
	}
	if cfg.TimeoutSeconds == 0 {
		cfg.TimeoutSeconds = DefaultTimeoutSeconds
	}
	if cfg.MaxOutputTokens == 0 {
		cfg.MaxOutputTokens = DefaultMaxOutputToken
	}
	if cfg.Provider == ProviderOllamaLocal && cfg.BaseURL == "" {
		cfg.BaseURL = "http://127.0.0.1:11434"
	}
}

// Validate enforces hard bounds. An invalid configuration must never fall back
// to a weaker interpretation of the operator's intent.
func (c Config) Validate() error {
	switch c.Mode {
	case ModeDisabled:
		return nil
	case ModeAssisted, ModeBounded:
	default:
		return fmt.Errorf("ai: unknown mode %q (use disabled, assisted or bounded)", c.Mode)
	}
	switch c.Provider {
	case ProviderOpenAICompatible, ProviderOllamaLocal:
	case ProviderNone, "":
		return fmt.Errorf("ai: mode %q requires a provider", c.Mode)
	default:
		return fmt.Errorf("ai: unknown provider %q (use %s or %s)", c.Provider, ProviderOpenAICompatible, ProviderOllamaLocal)
	}
	if c.BaseURL == "" {
		return errors.New("ai: base_url is required")
	}
	if c.Model == "" {
		return errors.New("ai: model is required")
	}
	if c.MaxRequests < 1 || c.MaxRequests > HardMaxRequests {
		return fmt.Errorf("ai: max_requests must be between 1 and %d", HardMaxRequests)
	}
	if c.MaxInputBytes < 1024 || c.MaxInputBytes > HardMaxInputBytes {
		return fmt.Errorf("ai: max_input_bytes must be between 1024 and %d", HardMaxInputBytes)
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > HardTimeoutSeconds {
		return fmt.Errorf("ai: timeout_seconds must be between 1 and %d", HardTimeoutSeconds)
	}
	if c.MaxOutputTokens < 64 || c.MaxOutputTokens > HardMaxOutputToken {
		return fmt.Errorf("ai: max_output_tokens must be between 64 and %d", HardMaxOutputToken)
	}
	return nil
}

// Timeout returns the configured per-request timeout.
func (c Config) Timeout() time.Duration {
	return time.Duration(c.TimeoutSeconds) * time.Second
}

// Enabled reports whether any AI call may happen.
func (c Config) Enabled() bool { return c.Mode == ModeAssisted || c.Mode == ModeBounded }

// APIKey returns the provider credential, reading it from APIKeyFile. Ollama's
// local API does not need one, so a missing file is only an error when it was
// explicitly configured.
func (c Config) APIKey() (string, error) {
	if strings.TrimSpace(c.APIKeyFile) == "" {
		return "", nil
	}
	data, err := os.ReadFile(c.APIKeyFile)
	if err != nil {
		return "", fmt.Errorf("ai: read api key file: %w", err)
	}
	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", errors.New("ai: api key file is empty")
	}
	return key, nil
}

// Redacted renders the configuration for logs without the key path value.
func (c Config) Redacted() map[string]any {
	m := map[string]any{
		"mode":              string(c.Mode),
		"provider":          c.Provider,
		"base_url":          c.BaseURL,
		"model":             c.Model,
		"max_requests":      c.MaxRequests,
		"max_input_bytes":   c.MaxInputBytes,
		"timeout_seconds":   c.TimeoutSeconds,
		"max_output_tokens": c.MaxOutputTokens,
		"send_source_code":  c.SendSourceCode,
		"api_key_present":   strings.TrimSpace(c.APIKeyFile) != "",
	}
	return m
}
