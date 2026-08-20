package api

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/analytics"
	"github.com/schmitzcode/network-monitoring/internal/config"
	"github.com/schmitzcode/network-monitoring/internal/crowdsec"
	"github.com/schmitzcode/network-monitoring/internal/database"
	"github.com/schmitzcode/network-monitoring/internal/ingest"
)

type Server struct {
	cfg       *config.Config
	store     *database.Store
	analytics *analytics.Service
	engine    *ingest.Engine
	cs        crowdsec.Client
	mux       *http.ServeMux
}

func NewServer(cfg *config.Config, store *database.Store, engine *ingest.Engine, cs crowdsec.Client, webRoot fs.FS) *Server {
	s := &Server{
		cfg:       cfg,
		store:     store,
		analytics: analytics.NewService(store, analytics.NewHeuristics(nil, cfg.FloodRequestsPerMin, cfg.FloodWindowSeconds, cfg.High404Threshold)),
		engine:    engine,
		cs:        cs,
		mux:       http.NewServeMux(),
	}
	s.routes(webRoot)
	return s
}

func (s *Server) Handler() http.Handler {
	return s.withMiddleware(s.mux)
}

func (s *Server) routes(webRoot fs.FS) {
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/api/status", s.handleStatus)
	s.mux.HandleFunc("/api/overview", s.handleOverview)
	s.mux.HandleFunc("/api/traffic/timeseries", s.handleTimeSeries)
	s.mux.HandleFunc("/api/clients", s.handleClients)
	s.mux.HandleFunc("/api/clients/", s.handleClientDetail)
	s.mux.HandleFunc("/api/suspicious", s.handleSuspicious)
	s.mux.HandleFunc("/api/hosts", s.handleHostsList)
	s.mux.HandleFunc("/api/hosts/", s.handleHostDetail)
	s.mux.HandleFunc("/api/paths/", s.handlePathDetail)
	s.mux.HandleFunc("/api/requests", s.handleRequests)
	s.mux.HandleFunc("/api/status-codes", s.handleStatusCodes)
	s.mux.HandleFunc("/api/crowdsec/decisions", s.handleDecisions)
	s.mux.HandleFunc("/api/crowdsec/metrics", s.handleCSMetrics)

	s.mux.Handle("/", http.FileServer(http.FS(webRoot)))
}

func (s *Server) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if s.cfg.AuthEnabled && !s.isPublicPath(r.URL.Path) {
			if !s.checkAuth(r) {
				w.Header().Set("WWW-Authenticate", `Basic realm="Security Dashboard"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isPublicPath(path string) bool {
	return path == "/health"
}

func (s *Server) rangeFromRequest(r *http.Request) analytics.TimeRange {
	q := r.URL.Query().Get("range")
	if q == "" {
		q = "24h"
	}
	return analytics.ParseRange(q, time.Now().UTC())
}

func (s *Server) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	status := s.engine.Status()
	healthy := true
	degraded := false

	if err := s.store.Ping(ctx); err != nil {
		healthy = false
	}
	if !status.LogsHealthy {
		degraded = true
	}
	if !status.CrowdSecLAPI {
		degraded = true
	}

	state := "healthy"
	code := http.StatusOK
	if !healthy {
		code = http.StatusServiceUnavailable
		state = "unhealthy"
	} else if degraded {
		state = "degraded"
	}

	w.WriteHeader(code)
	s.writeJSON(w, map[string]any{
		"status": state,
		"checks": status,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, s.engine.Status())
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	tr := s.rangeFromRequest(r)
	m, err := s.analytics.Overview(r.Context(), tr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, m)
}

func (s *Server) handleTimeSeries(w http.ResponseWriter, r *http.Request) {
	tr := s.rangeFromRequest(r)
	points, err := s.analytics.RequestsOverTime(r.Context(), tr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, points)
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	tr := s.rangeFromRequest(r)
	clients, err := s.analytics.TopClients(r.Context(), tr, 100)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, clients)
}

func (s *Server) handleClientDetail(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimPrefix(r.URL.Path, "/api/clients/")
	if ip == "" {
		http.Error(w, "missing ip", http.StatusBadRequest)
		return
	}
	tr := s.rangeFromRequest(r)
	detail, err := s.analytics.ClientDetail(r.Context(), ip, tr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, detail)
}

func (s *Server) handleSuspicious(w http.ResponseWriter, r *http.Request) {
	tr := s.rangeFromRequest(r)
	sum, err := s.analytics.SuspiciousSummary(r.Context(), tr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, sum)
}

func (s *Server) handleHostsList(w http.ResponseWriter, r *http.Request) {
	tr := s.rangeFromRequest(r)
	host := r.URL.Query().Get("host")
	rows, err := s.analytics.Hosts(r.Context(), tr, host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, rows)
}

func (s *Server) handleHostDetail(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimPrefix(r.URL.Path, "/api/hosts/")
	if host == "" {
		http.Error(w, "missing host", http.StatusBadRequest)
		return
	}
	host, _ = url.PathUnescape(host)
	tr := s.rangeFromRequest(r)
	detail, err := s.analytics.HostDetail(r.Context(), host, tr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, detail)
}

func (s *Server) handlePathDetail(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/paths/")
	if path == "" {
		http.Error(w, "missing path", http.StatusBadRequest)
		return
	}
	path, _ = url.PathUnescape(path)
	tr := s.rangeFromRequest(r)
	detail, err := s.analytics.PathDetail(r.Context(), path, tr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, detail)
}

func (s *Server) handleRequests(w http.ResponseWriter, r *http.Request) {
	tr := s.rangeFromRequest(r)
	f := analytics.ParseRequestFilter(r, tr)
	resp, err := s.analytics.ListRequests(r.Context(), f)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, resp)
}

func (s *Server) handleStatusCodes(w http.ResponseWriter, r *http.Request) {
	tr := s.rangeFromRequest(r)
	codes, err := s.analytics.StatusCodes(r.Context(), tr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, map[string]any{"codes": codes})
}

func (s *Server) handleDecisions(w http.ResponseWriter, r *http.Request) {
	active := r.URL.Query().Get("active") != "false"
	rows, err := s.analytics.Decisions(r.Context(), active)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.writeJSON(w, map[string]any{
		"decisions":   rows,
		"enforcement": analytics.FormatEnforcementLabel(s.cfg.CrowdSecEnforcement),
		"note":        "No remediation component is active. CrowdSec detects threats but does not block traffic. See README Phase 2 for enforcement setup.",
	})
}

func (s *Server) handleCSMetrics(w http.ResponseWriter, r *http.Request) {
	cached := s.engine.CrowdSecMetrics()
	if cached != nil {
		s.writeJSON(w, cached)
		return
	}
	if s.cs == nil {
		http.Error(w, "crowdsec client unavailable", http.StatusServiceUnavailable)
		return
	}
	m, err := s.cs.FetchMetrics(r.Context())
	if err != nil {
		status := s.engine.Status()
		s.writeJSON(w, map[string]any{
			"error":                 err.Error(),
			"crowdsec_metrics_healthy": status.CrowdSecMetrics,
			"crowdsec_metrics_error":   status.CrowdSecMetricsError,
		})
		return
	}
	s.writeJSON(w, m)
}
