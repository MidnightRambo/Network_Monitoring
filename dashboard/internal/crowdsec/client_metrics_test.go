package crowdsec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/schmitzcode/network-monitoring/internal/crowdsec"
)

func TestFetchMetricsParsing(t *testing.T) {
	body := `# HELP cs_filesource_hits_total lines
cs_filesource_hits_total{source="/logs/access.log"} 12387
cs_parser_hits_ok_total{source="file"} 12345
cs_parser_hits_ko_total{source="file"} 42
cs_info{version="v1.7.8"} 1
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	c := crowdsec.NewHTTPClient("", srv.URL+"/metrics", "")
	m, err := c.FetchMetrics(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m.AcquisitionLines != 12387 {
		t.Fatalf("acquisition: %v", m.AcquisitionLines)
	}
	if m.ParsedLines != 12345 {
		t.Fatalf("parsed: %v", m.ParsedLines)
	}
	if m.UnparsedLines != 42 {
		t.Fatalf("unparsed: %v", m.UnparsedLines)
	}
	if m.Version != "v1.7.8" {
		t.Fatalf("version: %q", m.Version)
	}
}

func TestFetchMetricsEmptyBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := crowdsec.NewHTTPClient("", srv.URL, "")
	if _, err := c.FetchMetrics(context.Background()); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty error, got %v", err)
	}
}

func TestStreamMissingAPIKey(t *testing.T) {
	c := crowdsec.NewHTTPClient("http://127.0.0.1:8080", "", "")
	_, err := c.StreamDecisions(context.Background(), true)
	if err == nil || !strings.Contains(err.Error(), "CROWDSEC_DASHBOARD_API_KEY") {
		t.Fatalf("expected key error, got %v", err)
	}
}
