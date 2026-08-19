package crowdsec_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/crowdsec"
	"github.com/schmitzcode/network-monitoring/internal/database"
)

func TestMockStreamAndSync(t *testing.T) {
	store, err := database.Open(filepath.Join(t.TempDir(), "cs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	mock := &crowdsec.MockClient{
		StreamFn: func(ctx context.Context, startup bool) (*crowdsec.StreamResponse, error) {
			if !startup {
				return &crowdsec.StreamResponse{}, nil
			}
			return &crowdsec.StreamResponse{
				New: []crowdsec.Decision{{
					ID: 1, Duration: "2h0m0s", Origin: "crowdsec", Scenario: "http-probing",
					Scope: "ip", Type: "ban", Value: "203.0.113.50",
				}},
			}, nil
		},
		HealthFn: func(ctx context.Context) error { return nil },
	}

	stream, err := mock.StreamDecisions(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := crowdsec.SyncDecisions(store, stream, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	n, _ := store.CountActiveDecisions()
	if n != 1 {
		t.Fatalf("active decisions: %d", n)
	}

	stream2, _ := mock.StreamDecisions(context.Background(), false)
	stream2.Deleted = []crowdsec.Decision{{ID: 1}}
	if err := crowdsec.SyncDecisions(store, stream2, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	n, _ = store.CountActiveDecisions()
	if n != 0 {
		t.Fatalf("expected deactivated decision")
	}
}

func TestAPIFailure(t *testing.T) {
	mock := &crowdsec.MockClient{
		StreamFn: func(ctx context.Context, startup bool) (*crowdsec.StreamResponse, error) {
			return nil, errors.New("lapi unavailable")
		},
	}
	if _, err := mock.StreamDecisions(context.Background(), true); err == nil {
		t.Fatal("expected error")
	}
}
