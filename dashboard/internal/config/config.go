package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

const DefaultRetention = 30 * 24 * time.Hour

type Config struct {
	ListenAddr            string
	LogDir                string
	DBPath                string
	CrowdSecLAPIURL       string
	CrowdSecMetricsURL    string
	CrowdSecAPIKey        string
	CrowdSecEnforcement   string
	AuthEnabled           bool
	AuthUsername          string
	AuthPasswordHash      string
	FloodRequestsPerMin   int
	FloodWindowSeconds    int
	High404Threshold      int
	Retention             time.Duration
	PollInterval          time.Duration
	CrowdSecSyncInterval  time.Duration
}

func Load() (*Config, error) {
	authEnabled, _ := strconv.ParseBool(envOr("DASHBOARD_AUTH_ENABLED", "false"))

	cfg := &Config{
		ListenAddr:            envOr("LISTEN_ADDR", ":8080"),
		LogDir:                envOr("LOG_DIR", "/logs"),
		DBPath:                envOr("DB_PATH", "/data/cache.db"),
		CrowdSecLAPIURL:       strings.TrimRight(envOr("CROWDSEC_LAPI_URL", "http://crowdsec:8080"), "/"),
		CrowdSecMetricsURL:    envOr("CROWDSEC_METRICS_URL", "http://crowdsec:6060/metrics"),
		CrowdSecAPIKey:        os.Getenv("CROWDSEC_DASHBOARD_API_KEY"),
		CrowdSecEnforcement:   envOr("CROWDSEC_ENFORCEMENT_MODE", "detection"),
		AuthEnabled:           authEnabled,
		AuthUsername:          envOr("DASHBOARD_USERNAME", "admin"),
		AuthPasswordHash:      os.Getenv("DASHBOARD_PASSWORD_HASH"),
		FloodRequestsPerMin:   envInt("FLOOD_REQUESTS_PER_MINUTE", 120),
		FloodWindowSeconds:    envInt("FLOOD_WINDOW_SECONDS", 60),
		High404Threshold:      envInt("HIGH_404_THRESHOLD", 20),
		Retention:             DefaultRetention,
		PollInterval:          15 * time.Second,
		CrowdSecSyncInterval:  30 * time.Second,
	}

	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
