package database

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) DB() *sql.DB {
	return s.db
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS file_state (
	path TEXT PRIMARY KEY,
	inode INTEGER NOT NULL,
	size INTEGER NOT NULL,
	offset INTEGER NOT NULL,
	mtime INTEGER NOT NULL,
	complete INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS request_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts INTEGER NOT NULL,
	client_ip TEXT NOT NULL,
	host TEXT NOT NULL,
	path TEXT NOT NULL,
	method TEXT NOT NULL,
	status INTEGER NOT NULL,
	status_class TEXT NOT NULL,
	suspicious INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_request_events_ts ON request_events(ts);
CREATE INDEX IF NOT EXISTS idx_request_events_ip ON request_events(client_ip);
CREATE INDEX IF NOT EXISTS idx_request_events_path ON request_events(path);

CREATE TABLE IF NOT EXISTS hourly_stats (
	bucket_ts INTEGER NOT NULL,
	client_ip TEXT NOT NULL,
	host TEXT NOT NULL,
	path TEXT NOT NULL,
	status_class TEXT NOT NULL,
	status_code INTEGER NOT NULL DEFAULT 0,
	count INTEGER NOT NULL,
	PRIMARY KEY (bucket_ts, client_ip, host, path, status_class, status_code)
);
CREATE INDEX IF NOT EXISTS idx_hourly_stats_bucket ON hourly_stats(bucket_ts);

CREATE TABLE IF NOT EXISTS ip_stats (
	client_ip TEXT PRIMARY KEY,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	total_requests INTEGER NOT NULL,
	success_2xx INTEGER NOT NULL,
	count_4xx INTEGER NOT NULL,
	count_404 INTEGER NOT NULL,
	count_5xx INTEGER NOT NULL,
	unique_paths INTEGER NOT NULL,
	peak_rpm REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS path_stats (
	path TEXT PRIMARY KEY,
	total_requests INTEGER NOT NULL,
	unique_ips INTEGER NOT NULL,
	top_ip TEXT NOT NULL,
	last_seen INTEGER NOT NULL,
	suspicious INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS host_stats (
	host TEXT PRIMARY KEY,
	total_requests INTEGER NOT NULL,
	unique_ips INTEGER NOT NULL,
	count_4xx INTEGER NOT NULL,
	count_5xx INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS crowdsec_decisions (
	id INTEGER PRIMARY KEY,
	scope TEXT NOT NULL,
	value TEXT NOT NULL,
	action TEXT NOT NULL,
	reason TEXT NOT NULL,
	origin TEXT NOT NULL,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	expiration INTEGER NOT NULL,
	active INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_cs_decisions_active ON crowdsec_decisions(active);
CREATE INDEX IF NOT EXISTS idx_cs_decisions_value ON crowdsec_decisions(value);

CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return s.ensureColumns()
}

func (s *Store) ensureColumns() error {
	cols, err := s.tableColumns("request_events")
	if err != nil {
		return err
	}
	if _, ok := cols["duration_ms"]; !ok {
		if _, err := s.db.Exec(`ALTER TABLE request_events ADD COLUMN duration_ms INTEGER`); err != nil {
			return fmt.Errorf("add duration_ms: %w", err)
		}
	}
	return nil
}

func (s *Store) tableColumns(table string) (map[string]bool, error) {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

type FileStateRow struct {
	Path     string
	Inode    uint64
	Size     int64
	Offset   int64
	Mtime    int64
	Complete bool
}

func (s *Store) GetFileState(path string) (*FileStateRow, error) {
	row := s.db.QueryRow(`SELECT path, inode, size, offset, mtime, complete FROM file_state WHERE path = ?`, path)
	var fs FileStateRow
	var complete int
	err := row.Scan(&fs.Path, &fs.Inode, &fs.Size, &fs.Offset, &fs.Mtime, &complete)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	fs.Complete = complete == 1
	return &fs, nil
}

func (s *Store) UpsertFileState(fs FileStateRow) error {
	complete := 0
	if fs.Complete {
		complete = 1
	}
	_, err := s.db.Exec(`
INSERT INTO file_state(path, inode, size, offset, mtime, complete)
VALUES(?,?,?,?,?,?)
ON CONFLICT(path) DO UPDATE SET inode=excluded.inode, size=excluded.size, offset=excluded.offset, mtime=excluded.mtime, complete=excluded.complete
`, fs.Path, fs.Inode, fs.Size, fs.Offset, fs.Mtime, complete)
	return err
}

type RequestEvent struct {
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

func (s *Store) InsertRequestEvent(ev RequestEvent) error {
	susp := 0
	if ev.Suspicious {
		susp = 1
	}
	_, err := s.db.Exec(`
INSERT INTO request_events(ts, client_ip, host, path, method, status, status_class, suspicious, duration_ms)
VALUES(?,?,?,?,?,?,?,?,?)
`, ev.TS.Unix(), ev.ClientIP, ev.Host, ev.Path, ev.Method, ev.Status, ev.StatusClass, susp, ev.DurationMS)
	return err
}

func (s *Store) UpsertHourlyStat(ts time.Time, ip, host, path, statusClass string, statusCode int) error {
	bucket := ts.Truncate(time.Hour).Unix()
	_, err := s.db.Exec(`
INSERT INTO hourly_stats(bucket_ts, client_ip, host, path, status_class, status_code, count)
VALUES(?,?,?,?,?,?,1)
ON CONFLICT(bucket_ts, client_ip, host, path, status_class, status_code)
DO UPDATE SET count = count + 1
`, bucket, ip, host, path, statusClass, statusCode)
	return err
}

func (s *Store) UpsertIPStat(ip string, ts time.Time, status int, path string, rpm float64) error {
	is404 := 0
	is4xx := 0
	is5xx := 0
	is2xx := 0
	switch {
	case status == 404:
		is404 = 1
		is4xx = 1
	case status >= 400 && status < 500:
		is4xx = 1
	case status >= 500:
		is5xx = 1
	case status >= 200 && status < 300:
		is2xx = 1
	}
	tsUnix := ts.Unix()
	_, err := s.db.Exec(`
INSERT INTO ip_stats(client_ip, first_seen, last_seen, total_requests, success_2xx, count_4xx, count_404, count_5xx, unique_paths, peak_rpm)
VALUES(?, ?, ?, 1, ?, ?, ?, ?, 1, ?)
ON CONFLICT(client_ip) DO UPDATE SET
  first_seen = MIN(first_seen, excluded.first_seen),
  last_seen = MAX(last_seen, excluded.last_seen),
  total_requests = total_requests + 1,
  success_2xx = success_2xx + excluded.success_2xx,
  count_4xx = count_4xx + excluded.count_4xx,
  count_404 = count_404 + excluded.count_404,
  count_5xx = count_5xx + excluded.count_5xx,
  peak_rpm = MAX(peak_rpm, excluded.peak_rpm)
`, ip, tsUnix, tsUnix, is2xx, is4xx, is404, is5xx, rpm)
	if err != nil {
		return err
	}
	// Update unique paths count periodically via separate query in analytics
	_ = path
	return nil
}

func statusClass(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500:
		return "5xx"
	default:
		return "other"
	}
}

func (s *Store) UpsertPathStat(path string, ip string, ts time.Time, suspicious bool) error {
	susp := 0
	if suspicious {
		susp = 1
	}
	_, err := s.db.Exec(`
INSERT INTO path_stats(path, total_requests, unique_ips, top_ip, last_seen, suspicious)
VALUES(?, 1, 1, ?, ?, ?)
ON CONFLICT(path) DO UPDATE SET
  total_requests = total_requests + 1,
  last_seen = MAX(last_seen, excluded.last_seen),
  suspicious = MAX(suspicious, excluded.suspicious),
  top_ip = CASE WHEN total_requests + 1 > total_requests THEN excluded.top_ip ELSE top_ip END
`, path, ip, ts.Unix(), susp)
	return err
}

func (s *Store) UpsertHostStat(host string, ip string, status int, ts time.Time) error {
	is4xx, is5xx := 0, 0
	if status >= 400 && status < 500 {
		is4xx = 1
	}
	if status >= 500 {
		is5xx = 1
	}
	_, err := s.db.Exec(`
INSERT INTO host_stats(host, total_requests, unique_ips, count_4xx, count_5xx)
VALUES(?, 1, 1, ?, ?)
ON CONFLICT(host) DO UPDATE SET
  total_requests = total_requests + 1,
  count_4xx = count_4xx + excluded.count_4xx,
  count_5xx = count_5xx + excluded.count_5xx
`, host, is4xx, is5xx)
	_ = ip
	_ = ts
	return err
}

func (s *Store) SetMeta(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Store) GetMeta(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (s *Store) PurgeOlderThan(cutoff time.Time) error {
	cutoffUnix := cutoff.Unix()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmts := []string{
		`DELETE FROM request_events WHERE ts < ?`,
		`DELETE FROM hourly_stats WHERE bucket_ts < ?`,
		`DELETE FROM crowdsec_decisions WHERE last_seen < ? AND active = 0`,
		`DELETE FROM crowdsec_decisions WHERE expiration > 0 AND expiration < ?`,
	}
	for _, q := range stmts {
		if _, err := tx.Exec(q, cutoffUnix); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type DecisionRow struct {
	ID         int64     `json:"id"`
	Scope      string    `json:"scope"`
	Value      string    `json:"value"`
	Action     string    `json:"action"`
	Reason     string    `json:"reason"`
	Origin     string    `json:"origin"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Expiration time.Time `json:"expiration"`
	Active     bool      `json:"active"`
}

func (s *Store) UpsertDecision(d DecisionRow) error {
	active := 0
	if d.Active {
		active = 1
	}
	exp := int64(0)
	if !d.Expiration.IsZero() {
		exp = d.Expiration.Unix()
	}
	_, err := s.db.Exec(`
INSERT INTO crowdsec_decisions(id, scope, value, action, reason, origin, first_seen, last_seen, expiration, active)
VALUES(?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET
  scope=excluded.scope, value=excluded.value, action=excluded.action, reason=excluded.reason,
  origin=excluded.origin, last_seen=excluded.last_seen, expiration=excluded.expiration, active=excluded.active
`, d.ID, d.Scope, d.Value, d.Action, d.Reason, d.Origin, d.FirstSeen.Unix(), d.LastSeen.Unix(), exp, active)
	return err
}

func (s *Store) DeactivateDecision(id int64, lastSeen time.Time) error {
	_, err := s.db.Exec(`UPDATE crowdsec_decisions SET active=0, last_seen=? WHERE id=?`, lastSeen.Unix(), id)
	return err
}

func (s *Store) CountActiveDecisions() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM crowdsec_decisions WHERE active=1`).Scan(&n)
	return n, err
}

func (s *Store) RebuildPathUniqueCounts() error {
	_, err := s.db.Exec(`
UPDATE path_stats SET unique_ips = (
  SELECT COUNT(DISTINCT client_ip) FROM request_events WHERE request_events.path = path_stats.path
)`)
	return err
}

func (s *Store) RebuildHostUniqueCounts() error {
	_, err := s.db.Exec(`
UPDATE host_stats SET unique_ips = (
  SELECT COUNT(DISTINCT client_ip) FROM request_events WHERE request_events.host = host_stats.host
)`)
	return err
}

func (s *Store) RebuildIPUniquePaths() error {
	_, err := s.db.Exec(`
UPDATE ip_stats SET unique_paths = (
  SELECT COUNT(DISTINCT path) FROM request_events WHERE request_events.client_ip = ip_stats.client_ip
)`)
	return err
}
