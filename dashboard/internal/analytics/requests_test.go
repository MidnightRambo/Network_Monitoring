package analytics_test

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/analytics"
	"github.com/schmitzcode/network-monitoring/internal/config"
	"github.com/schmitzcode/network-monitoring/internal/crowdsec"
	"github.com/schmitzcode/network-monitoring/internal/database"
	"github.com/schmitzcode/network-monitoring/internal/ingest"
)

func seedRequestDB(t *testing.T) (*database.Store, *analytics.Service) {
	t.Helper()
	store, err := database.Open(filepath.Join(t.TempDir(), "req.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	events := []database.RequestEvent{
		{TS: now, ClientIP: "1.2.3.4", Host: "a.example", Path: "/admin", Method: "GET", Status: 404, StatusClass: "4xx", Suspicious: true},
		{TS: now, ClientIP: "1.2.3.4", Host: "a.example", Path: "/api", Method: "POST", Status: 500, StatusClass: "5xx"},
		{TS: now, ClientIP: "5.6.7.8", Host: "b.example", Path: "/", Method: "GET", Status: 200, StatusClass: "2xx"},
		{TS: now, ClientIP: "5.6.7.8", Host: "b.example", Path: "/health", Method: "HEAD", Status: 200, StatusClass: "2xx"},
	}
	for _, ev := range events {
		if err := store.InsertRequestEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	svc := analytics.NewService(store, analytics.NewHeuristics(nil, 120, 60, 20))
	return store, svc
}

func TestRequestFiltering(t *testing.T) {
	store, svc := seedRequestDB(t)
	defer store.Close()
	ctx := context.Background()
	tr := analytics.TimeRange{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour), Label: "1h"}

	byIP, err := svc.ListRequests(ctx, database.RequestFilter{From: tr.From, To: tr.To, ClientIP: "1.2.3.4", Page: 1, Limit: 100})
	if err != nil || byIP.Total != 2 {
		t.Fatalf("ip filter: total=%d err=%v", byIP.Total, err)
	}

	byStatus, err := svc.ListRequests(ctx, database.RequestFilter{From: tr.From, To: tr.To, Status: 200, Page: 1, Limit: 100})
	if err != nil || byStatus.Total != 2 {
		t.Fatalf("status filter: total=%d", byStatus.Total)
	}

	susp := true
	bySusp, err := svc.ListRequests(ctx, database.RequestFilter{From: tr.From, To: tr.To, Suspicious: &susp, Page: 1, Limit: 100})
	if err != nil || bySusp.Total != 1 {
		t.Fatalf("suspicious filter: total=%d", bySusp.Total)
	}

	byHost, err := svc.ListRequests(ctx, database.RequestFilter{From: tr.From, To: tr.To, Host: "b.example", Page: 1, Limit: 100})
	if err != nil || byHost.Total != 2 {
		t.Fatalf("host filter: total=%d", byHost.Total)
	}

	byPath, err := svc.ListRequests(ctx, database.RequestFilter{From: tr.From, To: tr.To, PathPrefix: "/admin", Page: 1, Limit: 100})
	if err != nil || byPath.Total != 1 {
		t.Fatalf("path filter: total=%d", byPath.Total)
	}

	page1, _ := svc.ListRequests(ctx, database.RequestFilter{From: tr.From, To: tr.To, Page: 1, Limit: 1})
	page2, _ := svc.ListRequests(ctx, database.RequestFilter{From: tr.From, To: tr.To, Page: 2, Limit: 1})
	if page1.Total != 4 || len(page1.Requests) != 1 || len(page2.Requests) != 1 {
		t.Fatalf("pagination failed")
	}
}

func TestStatusCodeBreakdown(t *testing.T) {
	store, svc := seedRequestDB(t)
	defer store.Close()
	tr := analytics.TimeRange{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour), Label: "1h"}
	codes, err := svc.StatusCodes(context.Background(), tr)
	if err != nil {
		t.Fatal(err)
	}
	if codes["200"] != 2 || codes["404"] != 1 || codes["500"] != 1 {
		t.Fatalf("codes: %v", codes)
	}
}

func TestOverviewMatchesFilteredTotal(t *testing.T) {
	store, svc := seedRequestDB(t)
	defer store.Close()
	tr := analytics.TimeRange{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour), Label: "1h"}
	overview, err := svc.Overview(context.Background(), tr)
	if err != nil {
		t.Fatal(err)
	}
	all, err := svc.ListRequests(context.Background(), database.RequestFilter{From: tr.From, To: tr.To, Page: 1, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if overview.TotalRequests != all.Total {
		t.Fatalf("overview %d != filtered %d", overview.TotalRequests, all.Total)
	}
}

func TestParseRequestFilter(t *testing.T) {
	tr := analytics.TimeRange{From: time.Now().Add(-24 * time.Hour), To: time.Now(), Label: "24h"}
	req := httptest.NewRequest("GET", "/api/requests?ip=1.2.3.4&status=404&status_class=4xx&suspicious=true&page=2&limit=50", nil)
	f := analytics.ParseRequestFilter(req, tr)
	if f.ClientIP != "1.2.3.4" || f.Status != 404 || f.StatusClass != "4xx" || f.Suspicious == nil || !*f.Suspicious {
		t.Fatalf("filter: %+v", f)
	}
	if f.Page != 2 || f.Limit != 50 {
		t.Fatalf("pagination: page=%d limit=%d", f.Page, f.Limit)
	}
}

func TestCrowdSecUnavailableDegradedStatus(t *testing.T) {
	cfg := &config.Config{
		LogDir:              t.TempDir(),
		CrowdSecAPIKey:      "",
		FloodRequestsPerMin: 120,
		FloodWindowSeconds:  60,
		High404Threshold:    20,
		Retention:           config.DefaultRetention,
	}
	store, err := database.Open(filepath.Join(t.TempDir(), "ingest.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	engine := ingest.NewEngine(cfg, store, crowdsec.NewHTTPClient("http://127.0.0.1:1", "http://127.0.0.1:2/metrics", ""))
	st := engine.Status()
	if st.CrowdSecLAPI {
		t.Fatal("expected LAPI unhealthy")
	}
	if st.CrowdSecLAPIError == nil || *st.CrowdSecLAPIError == "" {
		t.Fatal("expected LAPI error message")
	}
}
