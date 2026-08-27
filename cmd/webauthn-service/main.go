package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	d "github.com/example/webauthn-ceremony-service/internal/ceremony_domain"
	"github.com/example/webauthn-ceremony-service/internal/store"
	"github.com/example/webauthn-ceremony-service/internal/transport"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	repo := store.NewMemory()
	_ = repo.SaveRP(d.RelyingParty{TenantID: "demo", ID: "login.example.test", Name: "Demo RP", Origins: []string{"https://login.example.test", "http://localhost:8080"}, Policy: d.Policy{ChallengeTTL: 5 * time.Minute, AllowDiscoverable: true, CounterRollbackAction: "compromise"}})
	svc := &d.Service{Repo: repo}
	srv := &http.Server{Addr: env("HTTP_ADDR", ":8080"), Handler: transport.NewHandler(svc, logger).Routes(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		logger.Info("server_started", "addr", srv.Addr)
		if e := srv.ListenAndServe(); e != nil && !errors.Is(e, http.ErrServerClosed) {
			logger.Error("server_failed", "error", e)
			os.Exit(1)
		}
	}()
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	logger.Info("server_stopped")
}
func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
