package analytics

import (
	"strings"
	"time"
)

var DefaultSuspiciousPaths = []string{
	"/.env",
	"/.git/config",
	"/wp-login.php",
	"/wp-admin/",
	"/xmlrpc.php",
	"/phpmyadmin/",
	"/admin",
	"/server-status",
	"/config.php",
}

type Heuristics struct {
	SuspiciousPaths     []string
	FloodRequestsPerMin int
	FloodWindowSeconds  int
	High404Threshold    int
}

func NewHeuristics(paths []string, floodRPM, floodWindow, high404 int) *Heuristics {
	if len(paths) == 0 {
		paths = DefaultSuspiciousPaths
	}
	return &Heuristics{
		SuspiciousPaths:     paths,
		FloodRequestsPerMin: floodRPM,
		FloodWindowSeconds:  floodWindow,
		High404Threshold:    high404,
	}
}

func (h *Heuristics) IsSuspiciousPath(path string) bool {
	normalized := strings.ToLower(path)
	for _, p := range h.SuspiciousPaths {
		p = strings.ToLower(p)
		if normalized == p || strings.HasPrefix(normalized, p) {
			return true
		}
	}
	return false
}

type IPWindowCounter struct {
	window time.Duration
	limit  int
	events []time.Time
}

func NewIPWindowCounter(limit int, windowSeconds int) *IPWindowCounter {
	return &IPWindowCounter{
		window: time.Duration(windowSeconds) * time.Second,
		limit:  limit,
	}
}

func (c *IPWindowCounter) Add(ts time.Time) int {
	cutoff := ts.Add(-c.window)
	i := 0
	for _, t := range c.events {
		if t.After(cutoff) {
			c.events[i] = t
			i++
		}
	}
	c.events = c.events[:i]
	c.events = append(c.events, ts)
	return len(c.events)
}

func (c *IPWindowCounter) PeakRPM() float64 {
	if len(c.events) == 0 {
		return 0
	}
	windowSec := c.window.Seconds()
	if windowSec <= 0 {
		return float64(len(c.events))
	}
	return float64(len(c.events)) / windowSec * 60
}

func (c *IPWindowCounter) IsFlood() bool {
	return c.PeakRPM() >= float64(c.limit)
}

type RiskLevel string

const (
	RiskNormal          RiskLevel = "normal"
	RiskElevated        RiskLevel = "elevated"
	RiskSuspicious      RiskLevel = "suspicious"
	RiskCrowdSecDecision RiskLevel = "CrowdSec decision"
)

func ComputeRisk(totalRequests, count404, count4xx, count5xx int, peakRPM float64, floodLimit int, high404 int, hasCrowdSecDecision bool, isSuspiciousPath bool) RiskLevel {
	if hasCrowdSecDecision {
		return RiskCrowdSecDecision
	}
	if peakRPM >= float64(floodLimit) {
		return RiskSuspicious
	}
	if count404 >= high404 {
		return RiskSuspicious
	}
	if isSuspiciousPath {
		return RiskSuspicious
	}
	errorRate := float64(count4xx+count5xx) / float64(max(totalRequests, 1))
	if errorRate > 0.5 && totalRequests >= 10 {
		return RiskElevated
	}
	if count404 >= high404/2 || peakRPM >= float64(floodLimit)/2 {
		return RiskElevated
	}
	return RiskNormal
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

type TimeRange struct {
	From time.Time
	To   time.Time
	Label string
}

func ParseRange(label string, now time.Time) TimeRange {
	switch label {
	case "1h":
		return TimeRange{From: now.Add(-1 * time.Hour), To: now, Label: "1h"}
	case "24h":
		return TimeRange{From: now.Add(-24 * time.Hour), To: now, Label: "24h"}
	case "7d":
		return TimeRange{From: now.Add(-7 * 24 * time.Hour), To: now, Label: "7d"}
	case "30d":
		return TimeRange{From: now.Add(-30 * 24 * time.Hour), To: now, Label: "30d"}
	default:
		return TimeRange{From: now.Add(-24 * time.Hour), To: now, Label: "24h"}
	}
}

func BucketDuration(label string) time.Duration {
	switch label {
	case "1h":
		return time.Minute
	case "24h":
		return time.Hour
	case "7d":
		return time.Hour
	case "30d":
		return 24 * time.Hour
	default:
		return time.Hour
	}
}

type FloodLabel string

const (
	FloodRequestFlood            FloodLabel = "Request Flood"
	FloodHighRequestRate         FloodLabel = "High Request Rate"
	FloodAutomatedScanningSuspected FloodLabel = "Automated Scanning Suspected"
)

func DetectFloodLabels(countInWindow int, peakRPM float64, uniquePaths int, count404 int, floodLimit int, high404 int) []FloodLabel {
	var labels []FloodLabel
	if peakRPM >= float64(floodLimit) {
		labels = append(labels, FloodRequestFlood)
	} else if peakRPM >= float64(floodLimit)/2 {
		labels = append(labels, FloodHighRequestRate)
	}
	if uniquePaths >= 20 && count404 >= high404/2 {
		labels = append(labels, FloodAutomatedScanningSuspected)
	}
	_ = countInWindow
	return labels
}
