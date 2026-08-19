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
	csHealthy    bool
	csMetricsOK  bool
	logsHealthy  bool
	startupDone  bool
}

func NewEngine(cfg *config.Config, store *database.Store, cs crowdsec.Client) *Engine {
	return &Engine{
		cfg:        cfg,
		store:      store,
		reader:     logs.NewReader(cfg.LogDir),
		heuristics: analytics.NewHeuristics(nil, cfg.FloodRequestsPerMin, cfg.FloodWindowSeconds, cfg.High404Threshold),
		csClient:   cs,
		ipCounters: map[string]*analytics.IPWindowCounter{},
	}
}

func (e *Engine) Run(ctx context.Context) {
	ticker := time.NewTicker(e.cfg.PollInterval)
	csTicker := time.NewTicker(e.cfg.CrowdSecSyncInterval)
	defer ticker.Stop()
	defer csTicker.Stop()

	e.ProcessOnce(ctx)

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

	ev := database.RequestEvent{
		TS:          entry.StartUTC,
		ClientIP:    entry.ClientHost,
		Host:        entry.RequestHost,
		Path:        entry.RequestPath,
		Method:      entry.RequestMethod,
		Status:      entry.DownstreamStatus,
		StatusClass: statusClass,
		Suspicious:  suspicious,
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
	if err != nil {
		e.mu.Lock()
		e.csHealthy = false
		e.mu.Unlock()
		return
	}
	now := time.Now().UTC()
	if err := crowdsec.SyncDecisions(e.store, stream, now); err != nil {
		log.Printf("sync decisions: %v", err)
	}
	e.mu.Lock()
	e.csHealthy = true
	e.lastCSSync = now
	e.startupDone = true
	e.mu.Unlock()

	if _, err := e.csClient.FetchMetrics(ctx); err == nil {
		e.mu.Lock()
		e.csMetricsOK = true
		e.mu.Unlock()
	} else {
		e.mu.Lock()
		e.csMetricsOK = false
		e.mu.Unlock()
	}
}

type Status struct {
	LogsHealthy   bool      `json:"logs_healthy"`
	CrowdSecLAPI  bool      `json:"crowdsec_lapi_healthy"`
	CrowdSecMetrics bool    `json:"crowdsec_metrics_healthy"`
	LastLogEvent  *time.Time `json:"last_log_event"`
	LastCSSync    *time.Time `json:"last_decision_sync"`
	Enforcement   string    `json:"enforcement"`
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
	return Status{
		LogsHealthy:     e.logsHealthy,
		CrowdSecLAPI:    e.csHealthy,
		CrowdSecMetrics: e.csMetricsOK,
		LastLogEvent:    lastLog,
		LastCSSync:      lastCS,
		Enforcement:     analytics.FormatEnforcementLabel(e.cfg.CrowdSecEnforcement),
	}
}

func (e *Engine) Rebuild(ctx context.Context) error {
	return analytics.NewService(e.store, e.heuristics).EnsureAggregates(ctx)
}
