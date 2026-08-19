package crowdsec

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/database"
)

type Decision struct {
	ID       int64  `json:"id"`
	Duration string `json:"duration"`
	Origin   string `json:"origin"`
	Scenario string `json:"scenario"`
	Scope    string `json:"scope"`
	Type     string `json:"type"`
	Value    string `json:"value"`
}

type StreamResponse struct {
	New     []Decision `json:"new"`
	Deleted []Decision `json:"deleted"`
}

type MetricsSummary struct {
	ParsedLines   float64
	UnparsedLines float64
	ActiveAlerts  float64
	Raw           map[string]float64
}

type Client interface {
	StreamDecisions(ctx context.Context, startup bool) (*StreamResponse, error)
	FetchMetrics(ctx context.Context) (*MetricsSummary, error)
	Health(ctx context.Context) error
}

type HTTPClient struct {
	baseURL    string
	metricsURL string
	apiKey     string
	http       *http.Client
}

func NewHTTPClient(lapiURL, metricsURL, apiKey string) *HTTPClient {
	return &HTTPClient{
		baseURL:    strings.TrimRight(lapiURL, "/"),
		metricsURL: metricsURL,
		apiKey:     apiKey,
		http:       &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *HTTPClient) StreamDecisions(ctx context.Context, startup bool) (*StreamResponse, error) {
	url := fmt.Sprintf("%s/v1/decisions/stream?startup=%t", c.baseURL, startup)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if c.apiKey != "" {
		req.Header.Set("X-Api-Key", c.apiKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("crowdsec stream: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	var out StreamResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

var metricLine = regexp.MustCompile(`^([a-zA-Z0-9_:]+)(?:\{[^}]*\})?\s+([0-9.eE+-]+)$`)

func (c *HTTPClient) FetchMetrics(ctx context.Context) (*MetricsSummary, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.metricsURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("crowdsec metrics: %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}

	summary := &MetricsSummary{Raw: map[string]float64{}}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := metricLine.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		v, _ := strconv.ParseFloat(m[2], 64)
		summary.Raw[m[1]] += v
		if strings.Contains(m[1], "parsed") && strings.Contains(m[1], "lines") {
			summary.ParsedLines += v
		}
		if strings.Contains(m[1], "unparsed") {
			summary.UnparsedLines += v
		}
		if strings.Contains(m[1], "alerts") {
			summary.ActiveAlerts += v
		}
	}
	return summary, nil
}

func (c *HTTPClient) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/heartbeat", nil)
	if err != nil {
		return err
	}
	if c.apiKey != "" {
		req.Header.Set("X-Api-Key", c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("heartbeat: %s", resp.Status)
	}
	return nil
}

func ParseDuration(d string) time.Duration {
	if d == "" {
		return 0
	}
	neg := strings.HasPrefix(d, "-")
	d = strings.TrimPrefix(d, "-")
	parts := strings.Split(d, "h")
	if len(parts) != 2 {
		return 0
	}
	hours, _ := strconv.Atoi(parts[0])
	rest := parts[1]
	minParts := strings.Split(rest, "m")
	mins := 0
	secs := 0.0
	if len(minParts) >= 1 {
		mins, _ = strconv.Atoi(minParts[0])
	}
	if len(minParts) >= 2 {
		secStr := strings.TrimSuffix(minParts[1], "s")
		secs, _ = strconv.ParseFloat(secStr, 64)
	}
	dur := time.Duration(hours)*time.Hour + time.Duration(mins)*time.Minute + time.Duration(secs*float64(time.Second))
	if neg {
		return -dur
	}
	return dur
}

func SyncDecisions(store *database.Store, stream *StreamResponse, now time.Time) error {
	for _, d := range stream.New {
		reason := d.Scenario
		if reason == "" {
			reason = d.Type
		}
		exp := now.Add(ParseDuration(d.Duration))
		row := database.DecisionRow{
			ID:         d.ID,
			Scope:      d.Scope,
			Value:      d.Value,
			Action:     d.Type,
			Reason:     reason,
			Origin:     d.Origin,
			FirstSeen:  now,
			LastSeen:   now,
			Expiration: exp,
			Active:     true,
		}
		if err := store.UpsertDecision(row); err != nil {
			return err
		}
	}
	for _, d := range stream.Deleted {
		if err := store.DeactivateDecision(d.ID, now); err != nil {
			return err
		}
	}
	return nil
}

type MockClient struct {
	StreamFn   func(ctx context.Context, startup bool) (*StreamResponse, error)
	MetricsFn  func(ctx context.Context) (*MetricsSummary, error)
	HealthFn   func(ctx context.Context) error
}

func (m *MockClient) StreamDecisions(ctx context.Context, startup bool) (*StreamResponse, error) {
	if m.StreamFn != nil {
		return m.StreamFn(ctx, startup)
	}
	return &StreamResponse{}, nil
}

func (m *MockClient) FetchMetrics(ctx context.Context) (*MetricsSummary, error) {
	if m.MetricsFn != nil {
		return m.MetricsFn(ctx)
	}
	return &MetricsSummary{}, nil
}

func (m *MockClient) Health(ctx context.Context) error {
	if m.HealthFn != nil {
		return m.HealthFn(ctx)
	}
	return nil
}
