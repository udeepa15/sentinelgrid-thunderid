package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/udeepa15/sentinelgrid/gateway/internal/auth"
	"github.com/udeepa15/sentinelgrid/gateway/internal/config"
	"github.com/udeepa15/sentinelgrid/gateway/internal/hitl"
	"github.com/udeepa15/sentinelgrid/gateway/internal/mcp"
)

func main() {
	cfg := config.Load()

	jwksVerifier := auth.NewJWKSVerifier(cfg.ThunderIDJWKSURL, cfg.ThunderIDIssuer, cfg.ThunderIDAudience)
	dpopVerifier := auth.NewDPoPVerifier()
	authzenClient := auth.NewAuthZENClient(cfg.ThunderIDAuthZENURL, cfg.ThunderIDDirectAuthSecret)
	hitlStore := hitl.NewStore()

	mux := http.NewServeMux()
	mcp.RegisterDiscoveryRoutes(mux, cfg)

	mcpHandler := mcp.NewHandler(cfg, jwksVerifier, dpopVerifier, authzenClient, hitlStore)
	mcpHandler.RegisterRoutes(mux)

	srv := &http.Server{
		Addr:              ":" + cfg.GatewayPort,
		Handler:           loggingMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf(
			"[sentinelgrid-gateway] listening on :%s (auth_enforce=%v, issuer=%s, aud=%s)",
			cfg.GatewayPort,
			cfg.AuthEnforce,
			cfg.ThunderIDIssuer,
			cfg.ThunderIDAudience,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[sentinelgrid-gateway] fatal server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	log.Println("[sentinelgrid-gateway] shutting down gracefully...")
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("[sentinelgrid-gateway] graceful shutdown warning: %v", err)
	}
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("[http] %s %s (%s)", r.Method, r.URL.Path, time.Since(start).Round(time.Microsecond))
	})
}
