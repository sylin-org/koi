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

// KOI2Preface represents a verified KOI/2 preface line emitted by Koi's local member transport.
type KOI2Preface struct {
	Kind        string // "local" or "member"
	Name        string
	CallerKeyID string
	TargetKeyID string
}

// ParseKOI2Preface parses a single KOI/2 preface line.
func ParseKOI2Preface(line string) (KOI2Preface, bool) {
	parts := strings.Fields(line)
	if len(parts) == 3 && parts[0] == "KOI/2" && parts[1] == "LOCAL" {
		return KOI2Preface{Kind: "local", Name: parts[2]}, true
	}
	if len(parts) == 5 && parts[0] == "KOI/2" && parts[1] == "MEMBER" && len(parts[3]) == 64 && len(parts[4]) == 64 {
		return KOI2Preface{
			Kind:        "member",
			Name:        parts[2],
			CallerKeyID: parts[3],
			TargetKeyID: parts[4],
		}, true
	}
	return KOI2Preface{}, false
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
