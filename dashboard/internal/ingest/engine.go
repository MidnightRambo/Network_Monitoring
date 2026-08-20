package ingest

import (
	"context"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/analytics"
	"github.com/schmitzcode/network-monitoring/internal/config"
	"github.com/schmitzcode/network-monitoring/internal/crowdsec"
	"github.com/schmitzcode/network-monitoring/internal/database"
	"github.com/schmitzcode/network-monitoring/internal/logs"
)

type Engine struct {
	cfg        *config.Config
	store      *database.Store
	reader     *logs.Reader
	heuristics *analytics.Heuristics
	csClient   crowdsec.Client

	mu           sync.RWMutex
	activeState  *logs.FileState
	ipCounters   map[string]*analytics.IPWindowCounter
	lastLogEvent time.Time
	lastCSSync   time.Time

	csLAPIHealthy    bool
	csLAPIError      string
	csLAPILastOK     *time.Time
	csMetricsHealthy bool
	csMetricsError   string
	csMetricsLastOK  *time.Time
	csMetricsCache   *crowdsec.MetricsSummary

	logsHealthy bool
	startupDone bool
}

func NewEngine(cfg *config.Config, store *database.Store, cs crowdsec.Client) *Engine {
	e := &Engine{
		cfg:        cfg,
		store:      store,
		reader:     logs.NewReader(cfg.LogDir),
		heuristics: analytics.NewHeuristics(nil, cfg.FloodRequestsPerMin, cfg.FloodWindowSeconds, cfg.High404Threshold),
		csClient:   cs,
		ipCounters: map[string]*analytics.IPWindowCounter{},
	}
	if cs != nil && cfg.CrowdSecAPIKey == "" {
		errMsg := "missing CROWDSEC_DASHBOARD_API_KEY (set same value as BOUNCER_KEY_dashboard in compose/.env)"
		e.csLAPIError = errMsg
		e.csMetricsError = errMsg
		log.Printf("crowdsec: %s", errMsg)
	}
	return e
}

func (e *Engine) Run(ctx context.Context) {
	ticker := time.NewTicker(e.cfg.PollInterval)
	csTicker := time.NewTicker(e.cfg.CrowdSecSyncInterval)
	defer ticker.Stop()
	defer csTicker.Stop()

	e.ProcessOnce(ctx)
	e.syncCrowdSec(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.ProcessOnce(ctx)
		case <-csTicker.C:
			e.syncCrowdSec(ctx)
		}
	}
}

func (e *Engine) ProcessOnce(ctx context.Context) {
	e.processAllFiles(ctx)
	e.purge(ctx)
}

func (e *Engine) processAllFiles(ctx context.Context) {
	if err := logs.DirReadable(e.cfg.LogDir); err != nil {
		e.mu.Lock()
		e.logsHealthy = false
		e.mu.Unlock()
		return
	}
	e.mu.Lock()
	e.logsHealthy = true
	e.mu.Unlock()

	files, err := e.reader.DiscoverFiles()
	if err != nil {
		log.Printf("discover files: %v", err)
		return
	}

	for _, path := range files {
		if ctx.Err() != nil {
			return
		}
		e.processFile(ctx, path)
	}

	state, _, err := e.reader.TailActive(func(entry *logs.Entry) error {
		return e.handleEntry(entry)
	}, e.activeState)
	if err == nil {
		e.activeState = state
	}
}

func (e *Engine) processFile(ctx context.Context, path string) {
	st, err := logs.StatFile(path)
	if err != nil {
		return
	}

	row, _ := e.store.GetFileState(path)
	complete := row != nil && row.Complete && row.Inode == st.Inode && row.Size == st.Size
	if complete {
		return
	}

	offset := int64(0)
	if row != nil && row.Inode == st.Inode {
		offset = row.Offset
	}

	isGz := strings.HasSuffix(path, ".gz")
	isActive := filepath.Base(path) == "access.log"

	newOffset, err := e.reader.ReadFrom(path, offset, func(entry *logs.Entry) error {
		return e.handleEntry(entry)
	})
	if err != nil {
		log.Printf("read %s: %v", path, err)
		return
	}

	completeFlag := !isActive || isGz
	if isGz {
		completeFlag = true
	}

	_ = e.store.UpsertFileState(database.FileStateRow{
		Path:     path,
		Inode:    st.Inode,
		Size:     st.Size,
		Offset:   newOffset,
		Mtime:    st.Mtime,
		Complete: completeFlag,
	})
}

func (e *Engine) handleEntry(entry *logs.Entry) error {
	if entry == nil {
		return nil
	}
	suspicious := e.heuristics.IsSuspiciousPath(entry.RequestPath)
	statusClass := logs.StatusClass(entry.DownstreamStatus)

	var durationMS *int64
	if entry.DurationMicros > 0 {
		ms := entry.DurationMicros / 1000
		durationMS = &ms
	}

	ev := database.RequestEvent{
		TS:          entry.StartUTC,
		ClientIP:    entry.ClientHost,
		Host:        entry.RequestHost,
		Path:        entry.RequestPath,
		Method:      entry.RequestMethod,
		Status:      entry.DownstreamStatus,
		StatusClass: statusClass,
		Suspicious:  suspicious,
		DurationMS:  durationMS,
	}
	if err := e.store.InsertRequestEvent(ev); err != nil {
		return err
	}
	if err := e.store.UpsertHourlyStat(entry.StartUTC, entry.ClientHost, entry.RequestHost, entry.RequestPath, statusClass, entry.DownstreamStatus); err != nil {
		return err
	}

	e.mu.Lock()
	counter, ok := e.ipCounters[entry.ClientHost]
	if !ok {
		counter = analytics.NewIPWindowCounter(e.cfg.FloodRequestsPerMin, e.cfg.FloodWindowSeconds)
		e.ipCounters[entry.ClientHost] = counter
	}
	counter.Add(entry.StartUTC)
	rpm := counter.PeakRPM()
	e.lastLogEvent = entry.StartUTC
	e.mu.Unlock()

	_ = e.store.UpsertIPStat(entry.ClientHost, entry.StartUTC, entry.DownstreamStatus, entry.RequestPath, rpm)
	_ = e.store.UpsertPathStat(entry.RequestPath, entry.ClientHost, entry.StartUTC, suspicious)
	_ = e.store.UpsertHostStat(entry.RequestHost, entry.ClientHost, entry.DownstreamStatus, entry.StartUTC)
	return nil
}

func (e *Engine) purge(ctx context.Context) {
	cutoff := time.Now().UTC().Add(-e.cfg.Retention)
	_ = e.store.PurgeOlderThan(cutoff)
}

func (e *Engine) syncCrowdSec(ctx context.Context) {
	if e.csClient == nil {
		return
	}

	startup := false
	e.mu.RLock()
	startup = !e.startupDone
	e.mu.RUnlock()

	stream, err := e.csClient.StreamDecisions(ctx, startup)
	now := time.Now().UTC()
	if err != nil {
		e.mu.Lock()
		e.csLAPIHealthy = false
		e.csLAPIError = err.Error()
		e.mu.Unlock()
	} else {
		if err := crowdsec.SyncDecisions(e.store, stream, now); err != nil {
			log.Printf("sync decisions: %v", err)
		}
		e.mu.Lock()
		e.csLAPIHealthy = true
		e.csLAPIError = ""
		e.csLAPILastOK = &now
		e.lastCSSync = now
		e.startupDone = true
		e.mu.Unlock()
	}

	metrics, err := e.csClient.FetchMetrics(ctx)
	if err != nil {
		e.mu.Lock()
		e.csMetricsHealthy = false
		e.csMetricsError = err.Error()
		e.mu.Unlock()
		return
	}
	e.mu.Lock()
	e.csMetricsHealthy = true
	e.csMetricsError = ""
	e.csMetricsLastOK = &now
	e.csMetricsCache = metrics
	e.mu.Unlock()
}

type Status struct {
	LogsHealthy            bool       `json:"logs_healthy"`
	CrowdSecLAPI           bool       `json:"crowdsec_lapi_healthy"`
	CrowdSecLAPIError      *string    `json:"crowdsec_lapi_error"`
	CrowdSecLAPILastOK     *time.Time `json:"crowdsec_lapi_last_ok"`
	CrowdSecMetrics        bool       `json:"crowdsec_metrics_healthy"`
	CrowdSecMetricsError   *string    `json:"crowdsec_metrics_error"`
	CrowdSecMetricsLastOK  *time.Time `json:"crowdsec_metrics_last_ok"`
	CrowdSecVersion        *string    `json:"crowdsec_version"`
	CrowdSecParsedLines    *float64   `json:"crowdsec_parsed_lines"`
	CrowdSecUnparsedLines  *float64   `json:"crowdsec_unparsed_lines"`
	CrowdSecAcquisition    *float64   `json:"crowdsec_acquisition_lines"`
	CrowdSecActiveAlerts   *float64   `json:"crowdsec_active_alerts"`
	CrowdSecActiveDecisions *float64  `json:"crowdsec_active_decisions"`
	CrowdSecBouncers       []crowdsec.BouncerInfo `json:"crowdsec_bouncers,omitempty"`
	CrowdSecLAPIURL        string     `json:"crowdsec_lapi_url,omitempty"`
	CrowdSecMetricsURL     string     `json:"crowdsec_metrics_url,omitempty"`
	Enforcement            string     `json:"enforcement"`
	EnforcementNote        string     `json:"enforcement_note"`
	LastLogEvent           *time.Time `json:"last_log_event"`
	LastCSSync             *time.Time `json:"last_decision_sync"`
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func floatPtr(v float64) *float64 {
	if v == 0 {
		return nil
	}
	return &v
}

func (e *Engine) Status() Status {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var lastLog, lastCS *time.Time
	if !e.lastLogEvent.IsZero() {
		t := e.lastLogEvent
		lastLog = &t
	}
	if !e.lastCSSync.IsZero() {
		t := e.lastCSSync
		lastCS = &t
	}

	st := Status{
		LogsHealthy:           e.logsHealthy,
		CrowdSecLAPI:          e.csLAPIHealthy,
		CrowdSecLAPIError:     strPtr(e.csLAPIError),
		CrowdSecLAPILastOK:    e.csLAPILastOK,
		CrowdSecMetrics:       e.csMetricsHealthy,
		CrowdSecMetricsError:  strPtr(e.csMetricsError),
		CrowdSecMetricsLastOK: e.csMetricsLastOK,
		Enforcement:           analytics.FormatEnforcementLabel(e.cfg.CrowdSecEnforcement),
		EnforcementNote:       "No remediation component is active. CrowdSec detects threats but does not block traffic. See README Phase 2 for enforcement setup.",
		LastLogEvent:          lastLog,
		LastCSSync:            lastCS,
	}

	if e.csClient != nil {
		st.CrowdSecLAPIURL = e.csClient.LAPIURL()
		st.CrowdSecMetricsURL = e.csClient.MetricsURL()
	}

	if e.csMetricsCache != nil {
		m := e.csMetricsCache
		if m.Version != "" {
			st.CrowdSecVersion = &m.Version
		}
		st.CrowdSecParsedLines = floatPtr(m.ParsedLines)
		st.CrowdSecUnparsedLines = floatPtr(m.UnparsedLines)
		st.CrowdSecAcquisition = floatPtr(m.AcquisitionLines)
		st.CrowdSecActiveAlerts = floatPtr(m.ActiveAlerts)
		st.CrowdSecActiveDecisions = floatPtr(m.ActiveDecisions)
		if len(m.Bouncers) > 0 {
			st.CrowdSecBouncers = m.Bouncers
		}
	}

	return st
}

func (e *Engine) Rebuild(ctx context.Context) error {
	return analytics.NewService(e.store, e.heuristics).EnsureAggregates(ctx)
}

func (e *Engine) CrowdSecMetrics() *crowdsec.MetricsSummary {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.csMetricsCache
}
