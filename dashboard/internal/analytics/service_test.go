package analytics_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/analytics"
	"github.com/schmitzcode/network-monitoring/internal/config"
	"github.com/schmitzcode/network-monitoring/internal/crowdsec"
	"github.com/schmitzcode/network-monitoring/internal/database"
	"github.com/schmitzcode/network-monitoring/internal/ingest"
	"github.com/schmitzcode/network-monitoring/internal/logs"
)

func TestAggregationFromFixtures(t *testing.T) {
	dir := filepath.Join("..", "logs", "testdata")
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := database.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := &config.Config{
		LogDir:              dir,
		FloodRequestsPerMin: 120,
		FloodWindowSeconds:  60,
		High404Threshold:    20,
		Retention:           config.DefaultRetention,
		PollInterval:        time.Second,
	}
	engine := ingest.NewEngine(cfg, store, &crowdsec.MockClient{})
	engine.ProcessOnce(context.Background())

	// Insert old event (>30 days) for retention test
	old := time.Now().UTC().Add(-31 * 24 * time.Hour)
	_ = store.InsertRequestEvent(database.RequestEvent{
		TS: old, ClientIP: "203.0.113.99", Host: "old.example", Path: "/", Method: "GET", Status: 200, StatusClass: "2xx",
	})

	svc := analytics.NewService(store, analytics.NewHeuristics(nil, 120, 60, 20))
	tr := analytics.TimeRange{From: time.Now().Add(-30 * 24 * time.Hour), To: time.Now(), Label: "30d"}
	m, err := svc.Overview(context.Background(), tr)
	if err != nil {
		t.Fatal(err)
	}
	if m.TotalRequests == 0 {
		t.Fatal("expected requests")
	}
	if m.UniqueIPs == 0 {
		t.Fatal("expected unique ips")
	}

	hosts, _ := svc.Hosts(context.Background(), tr, "")
	if len(hosts) == 0 {
		t.Fatal("expected hosts")
	}

	_ = store.PurgeOlderThan(time.Now().Add(-30 * 24 * time.Hour))
	var remaining int
	_ = store.DB().QueryRow(`SELECT COUNT(*) FROM request_events WHERE client_ip='203.0.113.99'`).Scan(&remaining)
	if remaining != 0 {
		t.Fatalf("retention failed, old rows remain: %d", remaining)
	}
}

func TestSuspiciousPathAggregation(t *testing.T) {
	r := logs.NewReader(filepath.Join("..", "logs", "testdata"))
	count := 0
	_, _ = r.ReadFrom(filepath.Join("..", "logs", "testdata", "access.log"), 0, func(e *logs.Entry) error {
		h := analytics.NewHeuristics(nil, 120, 60, 20)
		if h.IsSuspiciousPath(e.RequestPath) {
			count++
		}
		return nil
	})
	if count == 0 {
		t.Fatal("expected suspicious path hits in fixture")
	}
}
