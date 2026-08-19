package analytics_test

import (
	"testing"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/analytics"
)

func TestSuspiciousPaths(t *testing.T) {
	h := analytics.NewHeuristics(nil, 120, 60, 20)
	cases := []struct {
		path string
		want bool
	}{
		{"/.env", true},
		{"/.git/config", true},
		{"/wp-login.php", true},
		{"/api/health", false},
	}
	for _, c := range cases {
		if got := h.IsSuspiciousPath(c.path); got != c.want {
			t.Fatalf("%s: got %v want %v", c.path, got, c.want)
		}
	}
}

func TestRequestFloodThresholds(t *testing.T) {
	h := analytics.NewHeuristics(nil, 10, 60, 20)
	c := analytics.NewIPWindowCounter(h.FloodRequestsPerMin, h.FloodWindowSeconds)
	now := time.Now()
	for i := 0; i < 11; i++ {
		c.Add(now.Add(time.Duration(i) * time.Second))
	}
	if !c.IsFlood() {
		t.Fatal("expected flood")
	}
	labels := analytics.DetectFloodLabels(11, c.PeakRPM(), 25, 15, h.FloodRequestsPerMin, h.High404Threshold)
	if len(labels) == 0 {
		t.Fatal("expected flood labels")
	}
}

func TestHigh404Threshold(t *testing.T) {
	risk := analytics.ComputeRisk(100, 25, 25, 0, 1, 120, 20, false, false)
	if risk != analytics.RiskSuspicious {
		t.Fatalf("risk: %s", risk)
	}
}

func TestRiskCrowdSecDecision(t *testing.T) {
	risk := analytics.ComputeRisk(10, 0, 0, 0, 1, 120, 20, true, false)
	if risk != analytics.RiskCrowdSecDecision {
		t.Fatalf("risk: %s", risk)
	}
}
