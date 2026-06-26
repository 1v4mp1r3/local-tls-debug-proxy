package redact

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strings"
)

const DefaultReplacement = "[REDACTED]"

type Config struct {
	HeaderNames []string `json:"header_names"`
	BodyKeys    []string `json:"body_keys"`
	Patterns    []string `json:"patterns"`
	Replacement string   `json:"replacement"`
}

type Redactor struct {
	config   Config
	headers  map[string]struct{}
	bodyKeys map[string]struct{}
	patterns []*regexp.Regexp
}

func DefaultConfig() Config {
	return Config{
		HeaderNames: []string{
			"authorization",
			"cookie",
			"set-cookie",
			"proxy-authorization",
			"x-api-key",
			"x-auth-token",
		},
		BodyKeys: []string{
			"password",
			"passwd",
			"token",
			"access_token",
			"refresh_token",
			"secret",
			"api_key",
			"apikey",
		},
		Patterns: []string{
			`(?i)(bearer\s+)[a-z0-9._\-]+`,
			`(?i)(api[_-]?key["'\s:=]+)[a-z0-9._\-]+`,
		},
		Replacement: DefaultReplacement,
	}
}

func New(config Config) (*Redactor, error) {
	if config.Replacement == "" {
		config.Replacement = DefaultReplacement
	}
	r := &Redactor{
		config:   config,
		headers:  make(map[string]struct{}),
		bodyKeys: make(map[string]struct{}),
	}
	for _, h := range config.HeaderNames {
		r.headers[strings.ToLower(h)] = struct{}{}
	}
	for _, k := range config.BodyKeys {
		r.bodyKeys[strings.ToLower(k)] = struct{}{}
	}
	for _, pattern := range config.Patterns {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, err
		}
		r.patterns = append(r.patterns, compiled)
	}
	return r, nil
}

func Load(path string) (*Redactor, error) {
	cfg := DefaultConfig()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, err
		}
	}
	return New(cfg)
}

func (r *Redactor) Headers(in http.Header) map[string][]string {
	out := make(map[string][]string, len(in))
	for key, values := range in {
		if _, ok := r.headers[strings.ToLower(key)]; ok {
			out[key] = []string{r.config.Replacement}
			continue
		}
		out[key] = append([]string(nil), values...)
	}
	return out
}

func (r *Redactor) Body(contentType string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	if strings.Contains(strings.ToLower(contentType), "application/json") {
		var value any
		if err := json.Unmarshal(body, &value); err == nil {
			value = r.redactJSON(value)
			raw, err := json.Marshal(value)
			if err == nil {
				return r.applyPatterns(string(raw))
			}
		}
	}
	return r.applyPatterns(string(bytes.TrimSpace(body)))
}

func (r *Redactor) redactJSON(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, val := range typed {
			if _, ok := r.bodyKeys[strings.ToLower(key)]; ok {
				out[key] = r.config.Replacement
			} else {
				out[key] = r.redactJSON(val)
			}
		}
		return out
	case []any:
		for i, item := range typed {
			typed[i] = r.redactJSON(item)
		}
		return typed
	case string:
		return r.applyPatterns(typed)
	default:
		return typed
	}
}

func (r *Redactor) applyPatterns(value string) string {
	for _, pattern := range r.patterns {
		value = pattern.ReplaceAllString(value, "${1}"+r.config.Replacement)
	}
	return value
}
