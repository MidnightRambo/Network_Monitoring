package analytics

import (
	"math"
)

type RiskReason struct {
	Type      string   `json:"type"`
	Label     string   `json:"label"`
	Value     float64  `json:"value,omitempty"`
	Threshold float64  `json:"threshold,omitempty"`
	Paths     []string `json:"paths,omitempty"`
}

func RiskScore(level RiskLevel) int {
	switch level {
	case RiskCrowdSecDecision:
		return 100
	case RiskSuspicious:
		return 80
	case RiskElevated:
		return 50
	default:
		return 10
	}
}

type RiskInput struct {
	TotalRequests       int
	Count404            int
	Count4xx            int
	Count5xx            int
	PeakRPM             float64
	HasCrowdSecDecision bool
	SensitivePaths      []string
	FloodLimit          int
	High404Threshold    int
}

func ComputeRiskReasons(in RiskInput) []RiskReason {
	var reasons []RiskReason

	if in.HasCrowdSecDecision {
		reasons = append(reasons, RiskReason{
			Type:  "crowdsec_decision",
			Label: "Active CrowdSec decision",
		})
	}

	if in.PeakRPM >= float64(in.FloodLimit) {
		reasons = append(reasons, RiskReason{
			Type:      "high_request_rate",
			Label:     "High request rate",
			Value:     math.Round(in.PeakRPM*10) / 10,
			Threshold: float64(in.FloodLimit),
		})
	} else if in.PeakRPM >= float64(in.FloodLimit)/2 {
		reasons = append(reasons, RiskReason{
			Type:      "elevated_request_rate",
			Label:     "Elevated request rate",
			Value:     math.Round(in.PeakRPM*10) / 10,
			Threshold: float64(in.FloodLimit) / 2,
		})
	}

	if in.Count404 >= in.High404Threshold {
		ratio := float64(in.Count404) / float64(max(in.TotalRequests, 1))
		reasons = append(reasons, RiskReason{
			Type:      "high_404_ratio",
			Label:     "High 404 count",
			Value:     math.Round(ratio*100) / 100,
			Threshold: float64(in.High404Threshold),
		})
	} else if in.Count404 >= in.High404Threshold/2 {
		ratio := float64(in.Count404) / float64(max(in.TotalRequests, 1))
		reasons = append(reasons, RiskReason{
			Type:      "elevated_404_ratio",
			Label:     "Elevated 404 count",
			Value:     math.Round(ratio*100) / 100,
			Threshold: float64(in.High404Threshold / 2),
		})
	}

	errorRate := float64(in.Count4xx+in.Count5xx) / float64(max(in.TotalRequests, 1))
	if errorRate > 0.5 && in.TotalRequests >= 10 {
		reasons = append(reasons, RiskReason{
			Type:      "high_error_rate",
			Label:     "High error rate",
			Value:     math.Round(errorRate*100) / 100,
			Threshold: 0.5,
		})
	}

	if len(in.SensitivePaths) > 0 {
		paths := make([]string, len(in.SensitivePaths))
		for i, p := range in.SensitivePaths {
			paths[i] = RedactSensitiveQueryParams(p)
		}
		reasons = append(reasons, RiskReason{
			Type:  "sensitive_paths",
			Label: "Sensitive paths accessed",
			Paths: paths,
		})
	}

	return reasons
}

func ComputeRiskWithReasons(in RiskInput) (RiskLevel, int, []RiskReason) {
	reasons := ComputeRiskReasons(in)
	level := ComputeRisk(
		in.TotalRequests, in.Count404, in.Count4xx, in.Count5xx,
		in.PeakRPM, in.FloodLimit, in.High404Threshold,
		in.HasCrowdSecDecision, len(in.SensitivePaths) > 0,
	)
	return level, RiskScore(level), reasons
}
