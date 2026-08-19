package analytics

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/database"
)

type Service struct {
	db         *database.Store
	heuristics *Heuristics
}

func NewService(db *database.Store, h *Heuristics) *Service {
	return &Service{db: db, heuristics: h}
}

type OverviewMetrics struct {
	TotalRequests      int            `json:"total_requests"`
	UniqueIPs          int            `json:"unique_ips"`
	Count4xx           int            `json:"count_4xx"`
	Count5xx           int            `json:"count_5xx"`
	Count404           int            `json:"count_404"`
	Count2xx           int            `json:"count_2xx"`
	Count3xx           int            `json:"count_3xx"`
	SuspiciousRequests int            `json:"suspicious_requests"`
	ActiveDecisions    int            `json:"active_decisions"`
	RecentBlocked      int            `json:"recent_blocked"`
	StatusBreakdown    map[string]int `json:"status_breakdown"`
	TopErrorCodes      map[int]int      `json:"top_error_codes"`
}

func (s *Service) Overview(ctx context.Context, tr TimeRange) (*OverviewMetrics, error) {
	from, to := tr.From.Unix(), tr.To.Unix()
	m := &OverviewMetrics{StatusBreakdown: map[string]int{}, TopErrorCodes: map[int]int{}}

	err := s.db.DB().QueryRowContext(ctx, `
SELECT COUNT(*), COUNT(DISTINCT client_ip),
  SUM(CASE WHEN status_class='4xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN status_class='5xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN status=404 THEN 1 ELSE 0 END),
  SUM(CASE WHEN status_class='2xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN status_class='3xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN suspicious=1 THEN 1 ELSE 0 END)
FROM request_events WHERE ts >= ? AND ts <= ?
`, from, to).Scan(&m.TotalRequests, &m.UniqueIPs, &m.Count4xx, &m.Count5xx, &m.Count404, &m.Count2xx, &m.Count3xx, &m.SuspiciousRequests)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}

	rows, err := s.db.DB().QueryContext(ctx, `
SELECT status_class, COUNT(*) FROM request_events WHERE ts >= ? AND ts <= ? GROUP BY status_class
`, from, to)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var cls string
			var n int
			if rows.Scan(&cls, &n) == nil {
				m.StatusBreakdown[cls] = n
			}
		}
	}

	rows2, err := s.db.DB().QueryContext(ctx, `
SELECT status, COUNT(*) FROM request_events WHERE ts >= ? AND ts <= ? AND status >= 400 GROUP BY status ORDER BY COUNT(*) DESC LIMIT 10
`, from, to)
	if err == nil {
		defer rows2.Close()
		for rows2.Next() {
			var code, n int
			if rows2.Scan(&code, &n) == nil {
				m.TopErrorCodes[code] = n
			}
		}
	}

	m.ActiveDecisions, _ = s.db.CountActiveDecisions()
	_ = s.db.DB().QueryRowContext(ctx, `
SELECT COUNT(*) FROM crowdsec_decisions WHERE first_seen >= ? AND first_seen <= ?
`, from, to).Scan(&m.RecentBlocked)

	return m, nil
}

type TimePoint struct {
	Timestamp time.Time `json:"timestamp"`
	Requests  int       `json:"requests"`
	UniqueIPs int       `json:"unique_ips"`
	Count4xx  int       `json:"count_4xx"`
	Count5xx  int       `json:"count_5xx"`
}

func (s *Service) RequestsOverTime(ctx context.Context, tr TimeRange) ([]TimePoint, error) {
	bucketSec := int64(BucketDuration(tr.Label).Seconds())
	from, to := tr.From.Unix(), tr.To.Unix()

	rows, err := s.db.DB().QueryContext(ctx, `
SELECT (ts / ?) * ?, COUNT(*), COUNT(DISTINCT client_ip),
  SUM(CASE WHEN status_class='4xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN status_class='5xx' THEN 1 ELSE 0 END)
FROM request_events WHERE ts >= ? AND ts <= ?
GROUP BY (ts / ?) ORDER BY 1
`, bucketSec, bucketSec, from, to, bucketSec)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var points []TimePoint
	for rows.Next() {
		var bucket int64
		var reqs, ips, c4, c5 int
		if err := rows.Scan(&bucket, &reqs, &ips, &c4, &c5); err != nil {
			return nil, err
		}
		points = append(points, TimePoint{
			Timestamp: time.Unix(bucket, 0).UTC(),
			Requests:  reqs,
			UniqueIPs: ips,
			Count4xx:  c4,
			Count5xx:  c5,
		})
	}
	return points, nil
}

type ClientRow struct {
	IP              string  `json:"ip"`
	Requests        int     `json:"requests"`
	Success2xx      int     `json:"success_2xx"`
	Count4xx        int     `json:"count_4xx"`
	Count404        int     `json:"count_404"`
	Count5xx        int     `json:"count_5xx"`
	UniquePaths     int     `json:"unique_paths"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	PeakRPM         float64 `json:"peak_rpm"`
	Risk            string  `json:"risk"`
	CrowdSecStatus  string  `json:"crowdsec_status"`
}

func (s *Service) TopClients(ctx context.Context, tr TimeRange, limit int) ([]ClientRow, error) {
	from, to := tr.From.Unix(), tr.To.Unix()
	rows, err := s.db.DB().QueryContext(ctx, `
SELECT client_ip,
  COUNT(*) as reqs,
  SUM(CASE WHEN status_class='2xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN status_class='4xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN status=404 THEN 1 ELSE 0 END),
  SUM(CASE WHEN status_class='5xx' THEN 1 ELSE 0 END),
  COUNT(DISTINCT path),
  MIN(ts), MAX(ts)
FROM request_events WHERE ts >= ? AND ts <= ?
GROUP BY client_ip ORDER BY reqs DESC LIMIT ?
`, from, to, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ClientRow
	for rows.Next() {
		var r ClientRow
		var first, last int64
		if err := rows.Scan(&r.IP, &r.Requests, &r.Success2xx, &r.Count4xx, &r.Count404, &r.Count5xx, &r.UniquePaths, &first, &last); err != nil {
			return nil, err
		}
		r.FirstSeen = time.Unix(first, 0).UTC()
		r.LastSeen = time.Unix(last, 0).UTC()

		_ = s.db.DB().QueryRowContext(ctx, `SELECT peak_rpm FROM ip_stats WHERE client_ip = ?`, r.IP).Scan(&r.PeakRPM)

		var csActive int
		_ = s.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM crowdsec_decisions WHERE active=1 AND value LIKE ?`, r.IP+"%").Scan(&csActive)
		hasCS := csActive > 0
		if hasCS {
			r.CrowdSecStatus = "CrowdSec decision"
		} else {
			r.CrowdSecStatus = "none"
		}
		r.Risk = string(ComputeRisk(r.Requests, r.Count404, r.Count4xx, r.Count5xx, r.PeakRPM, s.heuristics.FloodRequestsPerMin, s.heuristics.High404Threshold, hasCS, false))
		out = append(out, r)
	}
	return out, nil
}

type PathRow struct {
	Path       string    `json:"path"`
	Requests   int       `json:"requests"`
	UniqueIPs  int       `json:"unique_ips"`
	TopIP      string    `json:"top_ip"`
	LastSeen   time.Time `json:"last_seen"`
	Suspicious bool      `json:"suspicious"`
}

func (s *Service) SuspiciousPaths(ctx context.Context, tr TimeRange) ([]PathRow, error) {
	from, to := tr.From.Unix(), tr.To.Unix()
	var paths []string
	for _, p := range s.heuristics.SuspiciousPaths {
		paths = append(paths, p)
	}

	var out []PathRow
	for _, sp := range paths {
		var r PathRow
		r.Path = sp
		var last int64
		err := s.db.DB().QueryRowContext(ctx, `
SELECT COUNT(*), COUNT(DISTINCT client_ip),
  (SELECT client_ip FROM request_events e2 WHERE e2.path LIKE ? || '%' AND ts >= ? AND ts <= ? GROUP BY client_ip ORDER BY COUNT(*) DESC LIMIT 1),
  MAX(ts)
FROM request_events WHERE path LIKE ? || '%' AND ts >= ? AND ts <= ?
`, sp, from, to, sp, from, to).Scan(&r.Requests, &r.UniqueIPs, &r.TopIP, &last)
		if err != nil || r.Requests == 0 {
			continue
		}
		r.LastSeen = time.Unix(last, 0).UTC()
		r.Suspicious = true
		out = append(out, r)
	}
	return out, nil
}

type HostRow struct {
	Host      string `json:"host"`
	Requests  int    `json:"requests"`
	UniqueIPs int    `json:"unique_ips"`
	Count4xx  int    `json:"count_4xx"`
	Count5xx  int    `json:"count_5xx"`
}

func (s *Service) Hosts(ctx context.Context, tr TimeRange, hostFilter string) ([]HostRow, error) {
	from, to := tr.From.Unix(), tr.To.Unix()
	query := `
SELECT host, COUNT(*), COUNT(DISTINCT client_ip),
  SUM(CASE WHEN status_class='4xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN status_class='5xx' THEN 1 ELSE 0 END)
FROM request_events WHERE ts >= ? AND ts <= ?`
	args := []any{from, to}
	if hostFilter != "" {
		query += ` AND host = ?`
		args = append(args, hostFilter)
	}
	query += ` GROUP BY host ORDER BY COUNT(*) DESC`

	rows, err := s.db.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []HostRow
	for rows.Next() {
		var r HostRow
		if err := rows.Scan(&r.Host, &r.Requests, &r.UniqueIPs, &r.Count4xx, &r.Count5xx); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

type SuspiciousSummary struct {
	HighRateIPs    []ClientRow `json:"high_rate_ips"`
	High404IPs     []ClientRow `json:"high_404_ips"`
	SuspiciousPaths []PathRow  `json:"suspicious_paths"`
	FloodLabels    []FloodEntry `json:"flood_labels"`
}

type FloodEntry struct {
	IP     string   `json:"ip"`
	Labels []string `json:"labels"`
	PeakRPM float64 `json:"peak_rpm"`
}

func (s *Service) SuspiciousSummary(ctx context.Context, tr TimeRange) (*SuspiciousSummary, error) {
	clients, err := s.TopClients(ctx, tr, 100)
	if err != nil {
		return nil, err
	}
	sum := &SuspiciousSummary{}
	for _, c := range clients {
		if c.PeakRPM >= float64(s.heuristics.FloodRequestsPerMin)/2 {
			sum.HighRateIPs = append(sum.HighRateIPs, c)
		}
		if c.Count404 >= s.heuristics.High404Threshold {
			sum.High404IPs = append(sum.High404IPs, c)
		}
		labels := DetectFloodLabels(0, c.PeakRPM, c.UniquePaths, c.Count404, s.heuristics.FloodRequestsPerMin, s.heuristics.High404Threshold)
		if len(labels) > 0 {
			var strLabels []string
			for _, l := range labels {
				strLabels = append(strLabels, string(l))
			}
			sum.FloodLabels = append(sum.FloodLabels, FloodEntry{IP: c.IP, Labels: strLabels, PeakRPM: c.PeakRPM})
		}
	}
	sum.SuspiciousPaths, _ = s.SuspiciousPaths(ctx, tr)
	return sum, nil
}

func (s *Service) Decisions(ctx context.Context, activeOnly bool) ([]database.DecisionRow, error) {
	q := `SELECT id, scope, value, action, reason, origin, first_seen, last_seen, expiration, active FROM crowdsec_decisions`
	if activeOnly {
		q += ` WHERE active=1`
	}
	q += ` ORDER BY last_seen DESC LIMIT 200`
	rows, err := s.db.DB().QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []database.DecisionRow
	for rows.Next() {
		var d database.DecisionRow
		var first, last, exp int64
		var active int
		if err := rows.Scan(&d.ID, &d.Scope, &d.Value, &d.Action, &d.Reason, &d.Origin, &first, &last, &exp, &active); err != nil {
			return nil, err
		}
		d.FirstSeen = time.Unix(first, 0).UTC()
		d.LastSeen = time.Unix(last, 0).UTC()
		if exp > 0 {
			d.Expiration = time.Unix(exp, 0).UTC()
		}
		d.Active = active == 1
		out = append(out, d)
	}
	return out, nil
}

func (s *Service) ClientDetail(ctx context.Context, ip string, tr TimeRange) (map[string]any, error) {
	from, to := tr.From.Unix(), tr.To.Unix()
	result := map[string]any{"ip": ip}

	var total int
	_ = s.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM request_events WHERE client_ip=? AND ts>=? AND ts<=?`, ip, from, to).Scan(&total)
	result["total_requests"] = total

	rows, _ := s.db.DB().QueryContext(ctx, `
SELECT path, COUNT(*) FROM request_events WHERE client_ip=? AND ts>=? AND ts<=? GROUP BY path ORDER BY COUNT(*) DESC LIMIT 20
`, ip, from, to)
	var paths []map[string]any
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var p string
			var n int
			if rows.Scan(&p, &n) == nil {
				paths = append(paths, map[string]any{"path": p, "requests": n})
			}
		}
	}
	result["top_paths"] = paths

	ts, _ := s.RequestsOverTime(ctx, tr)
	result["requests_over_time"] = ts

	decisions, _ := s.Decisions(ctx, false)
	var ipDecisions []database.DecisionRow
	for _, d := range decisions {
		if stringsContainsIP(d.Value, ip) {
			ipDecisions = append(ipDecisions, d)
		}
	}
	result["crowdsec_decisions"] = ipDecisions

	return result, nil
}

func stringsContainsIP(value, ip string) bool {
	value = strings.TrimSuffix(value, "/32")
	return value == ip || strings.HasPrefix(value, ip+"/")
}

func FormatEnforcementLabel(mode string) string {
	switch mode {
	case "active":
		return "CrowdSec Enforcement: Active"
	default:
		return "CrowdSec Enforcement: Detection only"
	}
}

func (s *Service) LastLogEvent(ctx context.Context) (*time.Time, error) {
	var ts int64
	err := s.db.DB().QueryRowContext(ctx, `SELECT MAX(ts) FROM request_events`).Scan(&ts)
	if err != nil || ts == 0 {
		return nil, err
	}
	t := time.Unix(ts, 0).UTC()
	return &t, nil
}

func (s *Service) EnsureAggregates(ctx context.Context) error {
	if err := s.db.RebuildPathUniqueCounts(); err != nil {
		return fmt.Errorf("path counts: %w", err)
	}
	if err := s.db.RebuildHostUniqueCounts(); err != nil {
		return fmt.Errorf("host counts: %w", err)
	}
	return s.db.RebuildIPUniquePaths()
}
