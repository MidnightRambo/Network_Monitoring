package analytics_test

import (
	"testing"

	"github.com/schmitzcode/network-monitoring/internal/analytics"
)

func TestComputeRiskReasons(t *testing.T) {
	reasons := analytics.ComputeRiskReasons(analytics.RiskInput{
		TotalRequests: 200, Count404: 95, Count4xx: 100, Count5xx: 0,
		PeakRPM: 130, FloodLimit: 120, High404Threshold: 20,
		SensitivePaths: []string{"/.env"},
	})
	if len(reasons) < 3 {
		t.Fatalf("expected multiple reasons, got %d", len(reasons))
	}
	types := map[string]bool{}
	for _, r := range reasons {
		types[r.Type] = true
	}
	for _, want := range []string{"high_request_rate", "high_404_ratio", "sensitive_paths"} {
		if !types[want] {
			t.Fatalf("missing reason type %s", want)
		}
	}
}

func TestRiskScore(t *testing.T) {
	if analytics.RiskScore(analytics.RiskSuspicious) != 80 {
		t.Fatal("unexpected score")
	}
}

func TestComputeRiskWithReasons(t *testing.T) {
	level, score, reasons := analytics.ComputeRiskWithReasons(analytics.RiskInput{
		TotalRequests: 50, Count404: 25, Count4xx: 25,
		PeakRPM: 130, FloodLimit: 120, High404Threshold: 20,
	})
	if level != analytics.RiskSuspicious {
		t.Fatalf("level: %s", level)
	}
	if score != 80 {
		t.Fatalf("score: %d", score)
	}
	if len(reasons) == 0 {
		t.Fatal("expected reasons")
	}
}
