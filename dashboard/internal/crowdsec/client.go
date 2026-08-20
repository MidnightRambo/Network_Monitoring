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

type BouncerInfo struct {
	Name             string `json:"name"`
	Revoked          bool   `json:"revoked_at"`
	LastPull         string `json:"last_pull"`
	Type             string `json:"type"`
	Version          string `json:"version"`
	AuthType         string `json:"auth_type"`
	AutoRegister     bool   `json:"auto_register"`
	CustomNamePrefix string `json:"custom_name_prefix"`
}

type MetricsSummary struct {
	ParsedLines       float64            `json:"parsed_lines"`
	UnparsedLines     float64            `json:"unparsed_lines"`
	AcquisitionLines  float64            `json:"acquisition_lines"`
	ActiveAlerts      float64            `json:"active_alerts"`
	ActiveDecisions   float64            `json:"active_decisions"`
	Version           string             `json:"version,omitempty"`
	Bouncers          []BouncerInfo      `json:"bouncers,omitempty"`
	Raw               map[string]float64 `json:"raw,omitempty"`
}

type Client interface {
	StreamDecisions(ctx context.Context, startup bool) (*StreamResponse, error)
	FetchMetrics(ctx context.Context) (*MetricsSummary, error)
	FetchBouncers(ctx context.Context) ([]BouncerInfo, error)
	Health(ctx context.Context) error
	LAPIURL() string
	MetricsURL() string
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
		apiKey:     strings.TrimSpace(apiKey),
		http:       &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *HTTPClient) LAPIURL() string  { return c.baseURL }
func (c *HTTPClient) MetricsURL() string { return c.metricsURL }

func (c *HTTPClient) setAPIKey(req *http.Request) {
	if c.apiKey != "" {
		req.Header.Set("X-Api-Key", c.apiKey)
	}
}

func (c *HTTPClient) StreamDecisions(ctx context.Context, startup bool) (*StreamResponse, error) {
	if c.apiKey == "" {
		return nil, fmt.Errorf("missing CROWDSEC_DASHBOARD_API_KEY (must match BOUNCER_KEY_dashboard in compose)")
	}
	url := fmt.Sprintf("%s/v1/decisions/stream?startup=%t", c.baseURL, startup)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	c.setAPIKey(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connection refused: %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("crowdsec stream: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	var out StreamResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode stream response: %w", err)
	}
	return &out, nil
}

var metricLine = regexp.MustCompile(`^([a-zA-Z0-9_:]+)(\{[^}]*\})?\s+([0-9.eE+-]+)$`)
var labelValue = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"`)

func parseMetricLabels(labelStr string) map[string]string {
	out := map[string]string{}
	for _, m := range labelValue.FindAllStringSubmatch(labelStr, -1) {
		if len(m) == 3 {
			out[m[1]] = m[2]
		}
	}
	return out
}

func (c *HTTPClient) FetchMetrics(ctx context.Context) (*MetricsSummary, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.metricsURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connection refused: %s: %w", c.metricsURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("crowdsec metrics: %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, fmt.Errorf("empty metrics response from %s", c.metricsURL)
	}

	summary := &MetricsSummary{Raw: map[string]float64{}}
	parsedAny := false
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := metricLine.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		parsedAny = true
		name, labels, valStr := m[1], m[2], m[3]
		v, _ := strconv.ParseFloat(valStr, 64)
		summary.Raw[name] += v

		switch {
		case name == "cs_info" || name == "crowdsec_info":
			if labels != "" {
				for k, lv := range parseMetricLabels(labels) {
					if k == "version" {
						summary.Version = lv
					}
				}
			}
		case strings.HasSuffix(name, "_hits_total") && strings.Contains(name, "source"):
			summary.AcquisitionLines += v
		case name == "cs_filesource_hits_total", name == "cs_lokisource_hits_total",
			name == "cs_journalctlsource_hits_total", name == "cs_syslogsource_hits_total":
			summary.AcquisitionLines += v
		case strings.Contains(name, "parser") && strings.Contains(name, "hits_ok"):
			summary.ParsedLines += v
		case strings.Contains(name, "parser") && (strings.Contains(name, "hits_ko") || strings.Contains(name, "hits_nok")):
			summary.UnparsedLines += v
		case strings.Contains(name, "node_hits_ok"):
			summary.ParsedLines += v
		case strings.Contains(name, "node_hits_ko"):
			summary.UnparsedLines += v
		case strings.Contains(name, "alerts") && strings.Contains(name, "active"):
			summary.ActiveAlerts += v
		case strings.Contains(name, "decisions") && strings.Contains(name, "active"):
			summary.ActiveDecisions += v
		}
	}
	if !parsedAny {
		return nil, fmt.Errorf("parse error: no prometheus metrics found at %s", c.metricsURL)
	}

	bouncers, _ := c.FetchBouncers(ctx)
	summary.Bouncers = bouncers
	return summary, nil
}

func (c *HTTPClient) FetchBouncers(ctx context.Context) ([]BouncerInfo, error) {
	if c.apiKey == "" {
		return nil, fmt.Errorf("missing CROWDSEC_DASHBOARD_API_KEY")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/watchers", nil)
	if err != nil {
		return nil, err
	}
	c.setAPIKey(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("bouncers: %s", resp.Status)
	}
	var out []BouncerInfo
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		// Some versions expose bouncers differently; degrade gracefully.
		return nil, nil
	}
	return out, nil
}

func (c *HTTPClient) Health(ctx context.Context) error {
	if c.apiKey == "" {
		return fmt.Errorf("missing CROWDSEC_DASHBOARD_API_KEY")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/heartbeat", nil)
	if err != nil {
		return err
	}
	c.setAPIKey(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("connection refused: %s: %w", c.baseURL, err)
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
	StreamFn    func(ctx context.Context, startup bool) (*StreamResponse, error)
	MetricsFn   func(ctx context.Context) (*MetricsSummary, error)
	HealthFn    func(ctx context.Context) error
	BouncersFn  func(ctx context.Context) ([]BouncerInfo, error)
	LAPIURLVal  string
	MetricsURLVal string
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

func (m *MockClient) FetchBouncers(ctx context.Context) ([]BouncerInfo, error) {
	if m.BouncersFn != nil {
		return m.BouncersFn(ctx)
	}
	return nil, nil
}

func (m *MockClient) Health(ctx context.Context) error {
	if m.HealthFn != nil {
		return m.HealthFn(ctx)
	}
	return nil
}

func (m *MockClient) LAPIURL() string {
	if m.LAPIURLVal != "" {
		return m.LAPIURLVal
	}
	return "http://crowdsec:8080"
}

func (m *MockClient) MetricsURL() string {
	if m.MetricsURLVal != "" {
		return m.MetricsURLVal
	}
	return "http://crowdsec:6060/metrics"
}
