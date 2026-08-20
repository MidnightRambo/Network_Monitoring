package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type RequestFilter struct {
	From         time.Time
	To           time.Time
	ClientIP     string
	Host         string
	Status       int
	StatusClass  string
	Method       string
	PathPrefix   string
	Suspicious   *bool
	Search       string
	Page         int
	Limit        int
	Sort         string
}

type RequestRow struct {
	ID          int64
	TS          time.Time
	ClientIP    string
	Host        string
	Path        string
	Method      string
	Status      int
	StatusClass string
	Suspicious  bool
	DurationMS  *int64
}

func (s *Store) CountRequests(ctx context.Context, f RequestFilter) (int, error) {
	where, args := buildRequestWhere(f)
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM request_events WHERE `+where, args...).Scan(&n)
	return n, err
}

func (s *Store) ListRequests(ctx context.Context, f RequestFilter) ([]RequestRow, error) {
	where, args := buildRequestWhere(f)
	order := requestOrder(f.Sort)
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	page := f.Page
	if page <= 0 {
		page = 1
	}
	offset := (page - 1) * limit

	q := fmt.Sprintf(`
SELECT id, ts, client_ip, host, path, method, status, status_class, suspicious, duration_ms
FROM request_events WHERE %s ORDER BY %s LIMIT ? OFFSET ?`, where, order)
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RequestRow
	for rows.Next() {
		var r RequestRow
		var ts int64
		var susp int
		var dur sqlNullInt64
		if err := rows.Scan(&r.ID, &ts, &r.ClientIP, &r.Host, &r.Path, &r.Method, &r.Status, &r.StatusClass, &susp, &dur); err != nil {
			return nil, err
		}
		r.TS = time.Unix(ts, 0).UTC()
		r.Suspicious = susp == 1
		if dur.Valid {
			v := dur.Int64
			r.DurationMS = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type sqlNullInt64 struct {
	Int64 int64
	Valid bool
}

func (n *sqlNullInt64) Scan(src any) error {
	if src == nil {
		n.Valid = false
		return nil
	}
	switch v := src.(type) {
	case int64:
		n.Int64 = v
		n.Valid = true
	case int:
		n.Int64 = int64(v)
		n.Valid = true
	default:
		return fmt.Errorf("unsupported type %T", src)
	}
	return nil
}

func buildRequestWhere(f RequestFilter) (string, []any) {
	parts := []string{"ts >= ?", "ts <= ?"}
	args := []any{f.From.Unix(), f.To.Unix()}

	if f.ClientIP != "" {
		parts = append(parts, "client_ip = ?")
		args = append(args, f.ClientIP)
	}
	if f.Host != "" {
		parts = append(parts, "host = ?")
		args = append(args, f.Host)
	}
	if f.Status > 0 {
		parts = append(parts, "status = ?")
		args = append(args, f.Status)
	}
	if f.StatusClass != "" {
		parts = append(parts, "status_class = ?")
		args = append(args, f.StatusClass)
	}
	if f.Method != "" {
		parts = append(parts, "UPPER(method) = UPPER(?)")
		args = append(args, f.Method)
	}
	if f.PathPrefix != "" {
		parts = append(parts, "path LIKE ?")
		args = append(args, f.PathPrefix+"%")
	}
	if f.Suspicious != nil {
		s := 0
		if *f.Suspicious {
			s = 1
		}
		parts = append(parts, "suspicious = ?")
		args = append(args, s)
	}
	if f.Search != "" {
		parts = append(parts, "(client_ip LIKE ? OR host LIKE ? OR path LIKE ? OR method LIKE ?)")
		like := "%" + f.Search + "%"
		args = append(args, like, like, like, like)
	}
	return strings.Join(parts, " AND "), args
}

func requestOrder(sort string) string {
	switch sort {
	case "ts_asc":
		return "ts ASC, id ASC"
	case "status_desc":
		return "status DESC, ts DESC"
	case "status_asc":
		return "status ASC, ts DESC"
	default:
		return "ts DESC, id DESC"
	}
}

func (s *Store) StatusCodeCounts(ctx context.Context, from, to time.Time) (map[int]int, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT status, COUNT(*) FROM request_events WHERE ts >= ? AND ts <= ? GROUP BY status ORDER BY status
`, from.Unix(), to.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]int{}
	for rows.Next() {
		var code, n int
		if err := rows.Scan(&code, &n); err != nil {
			return nil, err
		}
		out[code] = n
	}
	return out, rows.Err()
}

func (s *Store) MethodCounts(ctx context.Context, ip string, from, to time.Time) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT method, COUNT(*) FROM request_events WHERE client_ip = ? AND ts >= ? AND ts <= ? GROUP BY method
`, ip, from.Unix(), to.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var m string
		var n int
		if err := rows.Scan(&m, &n); err != nil {
			return nil, err
		}
		out[m] = n
	}
	return out, rows.Err()
}

func (s *Store) StatusClassCounts(ctx context.Context, ip, host, path string, from, to time.Time) (map[string]int, error) {
	q := `SELECT status_class, COUNT(*) FROM request_events WHERE ts >= ? AND ts <= ?`
	args := []any{from.Unix(), to.Unix()}
	if ip != "" {
		q += ` AND client_ip = ?`
		args = append(args, ip)
	}
	if host != "" {
		q += ` AND host = ?`
		args = append(args, host)
	}
	if path != "" {
		q += ` AND path = ?`
		args = append(args, path)
	}
	q += ` GROUP BY status_class`

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var cls string
		var n int
		if err := rows.Scan(&cls, &n); err != nil {
			return nil, err
		}
		out[cls] = n
	}
	return out, rows.Err()
}

func (s *Store) TopPathsForScope(ctx context.Context, ip, host string, from, to time.Time, limit int) ([]PathCount, error) {
	q := `SELECT path, COUNT(*) as n FROM request_events WHERE ts >= ? AND ts <= ?`
	args := []any{from.Unix(), to.Unix()}
	if ip != "" {
		q += ` AND client_ip = ?`
		args = append(args, ip)
	}
	if host != "" {
		q += ` AND host = ?`
		args = append(args, host)
	}
	q += ` GROUP BY path ORDER BY n DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PathCount
	for rows.Next() {
		var p PathCount
		if err := rows.Scan(&p.Path, &p.Count); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

type PathCount struct {
	Path  string
	Count int
}

func (s *Store) IPCountsForPath(ctx context.Context, path string, from, to time.Time, limit int) ([]IPCount, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT client_ip, COUNT(*) FROM request_events WHERE path = ? AND ts >= ? AND ts <= ?
GROUP BY client_ip ORDER BY COUNT(*) DESC LIMIT ?
`, path, from.Unix(), to.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IPCount
	for rows.Next() {
		var r IPCount
		if err := rows.Scan(&r.IP, &r.Count); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type IPCount struct {
	IP    string
	Count int
}

func (s *Store) SensitivePathsForIP(ctx context.Context, ip string, from, to time.Time, suspiciousPaths []string) ([]string, error) {
	if len(suspiciousPaths) == 0 {
		return nil, nil
	}
	var out []string
	seen := map[string]struct{}{}
	for _, sp := range suspiciousPaths {
		var n int
		err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM request_events WHERE client_ip = ? AND ts >= ? AND ts <= ? AND path LIKE ? || '%'
`, ip, from.Unix(), to.Unix(), sp).Scan(&n)
		if err != nil || n == 0 {
			continue
		}
		if _, ok := seen[sp]; !ok {
			seen[sp] = struct{}{}
			out = append(out, sp)
		}
	}
	return out, nil
}

func (s *Store) RecentRequestsForScope(ctx context.Context, ip, host, path string, from, to time.Time, limit int) ([]RequestRow, error) {
	f := RequestFilter{From: from, To: to, ClientIP: ip, Host: host, PathPrefix: path, Page: 1, Limit: limit, Sort: "ts_desc"}
	if path != "" {
		f.PathPrefix = ""
		// exact path via search hack - use ListRequests with path filter
		where, args := buildRequestWhere(f)
		where += " AND path = ?"
		args = append(args, path)
		q := fmt.Sprintf(`
SELECT id, ts, client_ip, host, path, method, status, status_class, suspicious, duration_ms
FROM request_events WHERE %s ORDER BY ts DESC LIMIT ?`, where)
		args = append(args, limit)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanRequestRows(rows)
	}
	return s.ListRequests(ctx, f)
}

func scanRequestRows(rows *sql.Rows) ([]RequestRow, error) {
	var out []RequestRow
	for rows.Next() {
		var r RequestRow
		var ts int64
		var susp int
		var dur sqlNullInt64
		if err := rows.Scan(&r.ID, &ts, &r.ClientIP, &r.Host, &r.Path, &r.Method, &r.Status, &r.StatusClass, &susp, &dur); err != nil {
			return nil, err
		}
		r.TS = time.Unix(ts, 0).UTC()
		r.Suspicious = susp == 1
		if dur.Valid {
			v := dur.Int64
			r.DurationMS = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
