package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/api"
	"github.com/schmitzcode/network-monitoring/internal/config"
	"github.com/schmitzcode/network-monitoring/internal/crowdsec"
	"github.com/schmitzcode/network-monitoring/internal/database"
	"github.com/schmitzcode/network-monitoring/internal/ingest"
	"github.com/schmitzcode/network-monitoring/web"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(runHealthcheck())
	}
	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: dashboard hash-password <password>")
			os.Exit(1)
		}
		hash, err := api.HashPassword(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(hash)
		return
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	if err := os.MkdirAll("/data", 0o755); err != nil && !os.IsExist(err) {
		log.Printf("mkdir /data: %v", err)
	}

	store, err := database.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer store.Close()

	cs := crowdsec.NewHTTPClient(cfg.CrowdSecLAPIURL, cfg.CrowdSecMetricsURL, cfg.CrowdSecAPIKey)
	engine := ingest.NewEngine(cfg, store, cs)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go engine.Run(ctx)

	webRoot := web.FS

	srv := api.NewServer(cfg, store, engine, cs, webRoot)
	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("listening on %s (host mapped via compose to LAN_BIND_IP)", cfg.ListenAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	_ = server.Shutdown(shutdownCtx)
}

func runHealthcheck() int {
	_, err := config.Load()
	if err != nil {
		return 1
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://127.0.0.1:8080/health")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return 1
	}
	return 0
}
