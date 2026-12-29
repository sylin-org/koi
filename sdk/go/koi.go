// Package koi provides a zero-dependency Go client for the Koi v1 local API
// and KOI/2 member-identity preface parsing.
package koi

import (
	"bytes"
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

// APIError captures a structured non-2xx error returned by Koi's /v1/ API.
type APIError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"error"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("koi HTTP %d (%s): %s", e.Status, e.Code, e.Message)
}

// KOI2Preface contains syntax only. Authenticate the IPC endpoint separately.
type KOI2Preface struct {
	Kind        string
	Name        string
	CallerKeyID string
	TargetKeyID string
}

var labelPattern = regexp.MustCompile("^[a-z0-9]+(-[a-z0-9]+)*$")
var keyPattern = regexp.MustCompile("^[0-9a-f]{64}$")

// ParseKOI2Preface parses one complete protocol line including its LF.
func ParseKOI2Preface(line string) (KOI2Preface, bool) {
	var empty KOI2Preface
	if len(line) > 416 || !strings.HasSuffix(line, "\n") {
		return empty, false
	}
	parts := strings.Split(line[:len(line)-1], " ")
	if len(parts) < 3 || parts[0] != "KOI/2" || len(parts[2]) > 253 {
		return empty, false
	}
	labels := strings.Split(parts[2], ".")
	for _, s := range labels {
		if len(s) > 63 || !labelPattern.MatchString(s) {
			return empty, false
		}
	}
	if labels[0] == "koi" {
		return empty, false
	}
	p := KOI2Preface{Kind: parts[1], Name: parts[2]}
	if p.Kind == "accept" && len(labels) == 1 && len(parts) == 3 {
		return p, true
	}
	if len(labels) < 3 {
		return empty, false
	}
	for _, key := range parts[3:] {
		if !keyPattern.MatchString(key) {
			return empty, false
		}
	}
	switch {
	case p.Kind == "connect" && len(parts) == 4:
		p.TargetKeyID = parts[3]
	case p.Kind == "member" && len(parts) == 5:
		p.CallerKeyID, p.TargetKeyID = parts[3], parts[4]
	default:
		return empty, false
	}
	return p, true
}

// Client talks to a local Koi daemon over loopback without inheriting HTTP proxies.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewClient creates a local Koi client targeting baseURL (defaults to http://127.0.0.1:5641).
func NewClient(baseURL, token string) *Client {
	if baseURL == "" {
		baseURL = "http://127.0.0.1:5641"
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTP: &http.Client{
			Transport: tr,
			Timeout:   10 * time.Second,
		},
	}
}

func (c *Client) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{Status: resp.StatusCode, Code: "http_error", Message: string(raw)}
		_ = json.Unmarshal(raw, apiErr)
		return nil, apiErr
	}
	return raw, nil
}

// Status fetches GET /v1/status as a decoded map.
func (c *Client) Status(ctx context.Context) (map[string]any, error) {
	raw, err := c.do(ctx, http.MethodGet, "/v1/status", nil)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

// Metrics fetches GET /metrics in Prometheus/OpenMetrics text exposition format.
func (c *Client) Metrics(ctx context.Context) (string, error) {
	raw, err := c.do(ctx, http.MethodGet, "/metrics", nil)
	return string(raw), err
}

// Query executes POST /v1/query against one Koi fact table.
func (c *Client) Query(ctx context.Context, source, output string, query map[string]any) (map[string]any, error) {
	if output == "" {
		output = "rows"
	}
	if query == nil {
		query = map[string]any{}
	}
	raw, err := c.do(ctx, http.MethodPost, "/v1/query", map[string]any{
		"source": source,
		"output": output,
		"query":  query,
	})
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

// Explain fetches GET /v1/explain/<target>.
func (c *Client) Explain(ctx context.Context, target string) (map[string]any, error) {
	raw, err := c.do(ctx, http.MethodGet, "/v1/explain/"+url.PathEscape(target), nil)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}
