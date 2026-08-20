package analytics

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/database"
)

func ParseRequestFilter(r *http.Request, tr TimeRange) database.RequestFilter {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	f := database.RequestFilter{
		From:        tr.From,
		To:          tr.To,
		ClientIP:    q.Get("ip"),
		Host:        q.Get("host"),
		Method:      q.Get("method"),
		PathPrefix:  q.Get("path"),
		Search:      q.Get("search"),
		Page:        page,
		Limit:       limit,
		Sort:        q.Get("sort"),
	}
	if sc := q.Get("status_class"); sc != "" {
		f.StatusClass = normalizeStatusClass(sc)
	}
	if st := q.Get("status"); st != "" {
		if n, err := strconv.Atoi(st); err == nil {
			f.Status = n
		}
	}
	if q.Get("suspicious") == "true" {
		v := true
		f.Suspicious = &v
	}
	return f
}

func normalizeStatusClass(sc string) string {
	sc = strings.ToLower(strings.TrimSpace(sc))
	switch sc {
	case "2xx", "3xx", "4xx", "5xx":
		return sc
	case "5":
		return "5xx"
	case "4":
		return "4xx"
	default:
		if strings.HasSuffix(sc, "xx") {
			return sc
		}
	}
	return sc
}

func (s *Service) ListRequests(ctx context.Context, f database.RequestFilter) (*RequestListResponse, error) {
	total, err := s.db.CountRequests(ctx, f)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.ListRequests(ctx, f)
	if err != nil {
		return nil, err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	page := f.Page
	if page <= 0 {
		page = 1
	}
	out := &RequestListResponse{Total: total, Page: page, Limit: limit}
	for _, row := range rows {
		out.Requests = append(out.Requests, requestItemFromRow(row))
	}
	return out, nil
}

func requestItemFromRow(row database.RequestRow) RequestListItem {
	return RequestListItem{
		ID:          row.ID,
		TS:          row.TS,
		ClientIP:    row.ClientIP,
		Host:        row.Host,
		Path:        RedactSensitiveQueryParams(row.Path),
		Method:      row.Method,
		Status:      row.Status,
		StatusClass: row.StatusClass,
		Suspicious:  row.Suspicious,
		DurationMS:  row.DurationMS,
	}
}

func (s *Service) StatusCodes(ctx context.Context, tr TimeRange) (map[string]int, error) {
	counts, err := s.db.StatusCodeCounts(ctx, tr.From, tr.To)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for code, n := range counts {
		out[strconv.Itoa(code)] = n
	}
	return out, nil
}

type HostDetail struct {
	Host              string         `json:"host"`
	TotalRequests     int            `json:"total_requests"`
	UniqueIPs         int            `json:"unique_ips"`
	StatusBreakdown   map[string]int `json:"status_breakdown"`
	TopPaths          []PathStat     `json:"top_paths"`
	SuspiciousPaths   []PathStat     `json:"suspicious_paths"`
	Recent5xx         []RequestListItem `json:"recent_5xx"`
}

type PathStat struct {
	Path     string `json:"path"`
	Requests int    `json:"requests"`
}

func (s *Service) HostDetail(ctx context.Context, host string, tr TimeRange) (*HostDetail, error) {
	from, to := tr.From.Unix(), tr.To.Unix()
	d := &HostDetail{Host: host, StatusBreakdown: map[string]int{}}

	err := s.db.DB().QueryRowContext(ctx, `
SELECT COUNT(*), COUNT(DISTINCT client_ip) FROM request_events WHERE host = ? AND ts >= ? AND ts <= ?
`, host, from, to).Scan(&d.TotalRequests, &d.UniqueIPs)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}

	breakdown, _ := s.db.StatusClassCounts(ctx, "", host, "", tr.From, tr.To)
	d.StatusBreakdown = breakdown

	paths, _ := s.db.TopPathsForScope(ctx, "", host, tr.From, tr.To, 20)
	for _, p := range paths {
		d.TopPaths = append(d.TopPaths, PathStat{Path: RedactSensitiveQueryParams(p.Path), Requests: p.Count})
	}

	for _, sp := range s.heuristics.SuspiciousPaths {
		var n int
		_ = s.db.DB().QueryRowContext(ctx, `
SELECT COUNT(*) FROM request_events WHERE host = ? AND ts >= ? AND ts <= ? AND path LIKE ? || '%'
`, host, from, to, sp).Scan(&n)
		if n > 0 {
			d.SuspiciousPaths = append(d.SuspiciousPaths, PathStat{Path: sp, Requests: n})
		}
	}

	f := database.RequestFilter{
		From: tr.From, To: tr.To, Host: host, StatusClass: "5xx", Page: 1, Limit: 10, Sort: "ts_desc",
	}
	recent, _ := s.db.ListRequests(ctx, f)
	for _, row := range recent {
		d.Recent5xx = append(d.Recent5xx, requestItemFromRow(row))
	}

	return d, nil
}

type PathDetail struct {
	Path            string            `json:"path"`
	TotalRequests   int               `json:"total_requests"`
	UniqueIPs       int               `json:"unique_ips"`
	StatusBreakdown map[string]int    `json:"status_breakdown"`
	SourceIPs       []IPCountStat     `json:"source_ips"`
	RecentRequests  []RequestListItem `json:"recent_requests"`
	Suspicious      bool              `json:"suspicious"`
}

type IPCountStat struct {
	IP       string `json:"ip"`
	Requests int    `json:"requests"`
}

func (s *Service) PathDetail(ctx context.Context, path string, tr TimeRange) (*PathDetail, error) {
	from, to := tr.From.Unix(), tr.To.Unix()
	d := &PathDetail{
		Path:            RedactSensitiveQueryParams(path),
		StatusBreakdown: map[string]int{},
		Suspicious:      s.heuristics.IsSuspiciousPath(path),
	}

	err := s.db.DB().QueryRowContext(ctx, `
SELECT COUNT(*), COUNT(DISTINCT client_ip) FROM request_events WHERE path = ? AND ts >= ? AND ts <= ?
`, path, from, to).Scan(&d.TotalRequests, &d.UniqueIPs)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}

	breakdown, _ := s.db.StatusClassCounts(ctx, "", "", path, tr.From, tr.To)
	d.StatusBreakdown = breakdown

	ips, _ := s.db.IPCountsForPath(ctx, path, tr.From, tr.To, 50)
	for _, ip := range ips {
		d.SourceIPs = append(d.SourceIPs, IPCountStat{IP: ip.IP, Requests: ip.Count})
	}

	recent, _ := s.db.RecentRequestsForScope(ctx, "", "", path, tr.From, tr.To, 20)
	for _, row := range recent {
		d.RecentRequests = append(d.RecentRequests, requestItemFromRow(row))
	}

	return d, nil
}

func (s *Service) ClientDetailEnhanced(ctx context.Context, ip string, tr TimeRange) (map[string]any, error) {
	from, to := tr.From.Unix(), tr.To.Unix()
	result := map[string]any{"ip": ip}

	var total, c2xx, c4xx, c404, c5xx, uniquePaths int
	var first, last int64
	err := s.db.DB().QueryRowContext(ctx, `
SELECT COUNT(*),
  SUM(CASE WHEN status_class='2xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN status_class='4xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN status=404 THEN 1 ELSE 0 END),
  SUM(CASE WHEN status_class='5xx' THEN 1 ELSE 0 END),
  COUNT(DISTINCT path), MIN(ts), MAX(ts)
FROM request_events WHERE client_ip = ? AND ts >= ? AND ts <= ?
`, ip, from, to).Scan(&total, &c2xx, &c4xx, &c404, &c5xx, &uniquePaths, &first, &last)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	result["total_requests"] = total
	result["success_2xx"] = c2xx
	result["count_4xx"] = c4xx
	result["count_404"] = c404
	result["count_5xx"] = c5xx
	result["unique_paths"] = uniquePaths
	if first > 0 {
		result["first_seen"] = time.Unix(first, 0).UTC()
	}
	if last > 0 {
		result["last_seen"] = time.Unix(last, 0).UTC()
	}

	var peakRPM float64
	_ = s.db.DB().QueryRowContext(ctx, `SELECT peak_rpm FROM ip_stats WHERE client_ip = ?`, ip).Scan(&peakRPM)
	result["peak_rpm"] = peakRPM

	var csActive int
	_ = s.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM crowdsec_decisions WHERE active=1 AND value LIKE ?`, ip+"%").Scan(&csActive)
	hasCS := csActive > 0
	if hasCS {
		result["crowdsec_status"] = "CrowdSec decision"
	} else {
		result["crowdsec_status"] = "none"
	}

	sensitive, _ := s.db.SensitivePathsForIP(ctx, ip, tr.From, tr.To, s.heuristics.SuspiciousPaths)
	riskIn := RiskInput{
		TotalRequests: total, Count404: c404, Count4xx: c4xx, Count5xx: c5xx,
		PeakRPM: peakRPM, HasCrowdSecDecision: hasCS, SensitivePaths: sensitive,
		FloodLimit: s.heuristics.FloodRequestsPerMin, High404Threshold: s.heuristics.High404Threshold,
	}
	level, score, reasons := ComputeRiskWithReasons(riskIn)
	result["risk"] = string(level)
	result["risk_score"] = score
	result["risk_reasons"] = reasons

	paths, _ := s.db.TopPathsForScope(ctx, ip, "", tr.From, tr.To, 20)
	var topPaths []map[string]any
	for _, p := range paths {
		topPaths = append(topPaths, map[string]any{"path": RedactSensitiveQueryParams(p.Path), "requests": p.Count})
	}
	result["top_paths"] = topPaths

	methods, _ := s.db.MethodCounts(ctx, ip, tr.From, tr.To)
	result["methods"] = methods

	breakdown, _ := s.db.StatusClassCounts(ctx, ip, "", "", tr.From, tr.To)
	result["status_breakdown"] = breakdown

	ts, _ := s.clientTimeSeries(ctx, ip, tr)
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

func (s *Service) clientTimeSeries(ctx context.Context, ip string, tr TimeRange) ([]TimePoint, error) {
	bucketSec := int64(BucketDuration(tr.Label).Seconds())
	from, to := tr.From.Unix(), tr.To.Unix()

	rows, err := s.db.DB().QueryContext(ctx, `
SELECT (ts / ?) * ?, COUNT(*), COUNT(DISTINCT client_ip),
  SUM(CASE WHEN status_class='4xx' THEN 1 ELSE 0 END),
  SUM(CASE WHEN status_class='5xx' THEN 1 ELSE 0 END)
FROM request_events WHERE client_ip = ? AND ts >= ? AND ts <= ?
GROUP BY (ts / ?) ORDER BY 1
`, bucketSec, bucketSec, ip, from, to, bucketSec)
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

func (s *Service) OverviewStatusCodes(ctx context.Context, tr TimeRange) (map[string]int, error) {
	return s.StatusCodes(ctx, tr)
}

func (s *Service) CountFiltered(ctx context.Context, f database.RequestFilter) (int, error) {
	return s.db.CountRequests(ctx, f)
}

// TopClientsWithRisk loads client rows with risk reasons computed server-side.
func (s *Service) TopClientsWithRisk(ctx context.Context, tr TimeRange, limit int) ([]ClientRow, error) {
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

		sensitive, _ := s.db.SensitivePathsForIP(ctx, r.IP, tr.From, tr.To, s.heuristics.SuspiciousPaths)
		level, score, reasons := ComputeRiskWithReasons(RiskInput{
			TotalRequests: r.Requests, Count404: r.Count404, Count4xx: r.Count4xx, Count5xx: r.Count5xx,
			PeakRPM: r.PeakRPM, HasCrowdSecDecision: hasCS, SensitivePaths: sensitive,
			FloodLimit: s.heuristics.FloodRequestsPerMin, High404Threshold: s.heuristics.High404Threshold,
		})
		r.Risk = string(level)
		r.RiskScore = score
		r.RiskReasons = reasons
		out = append(out, r)
	}
	return out, nil
}
