// Command wag-gateway is a self-hosted OAuth authorization server that accepts
// Workload Authorization Grants (WAG) from AI-agent platforms and exchanges
// them, after policy, for tokens from a pluggable backend.
//
// Usage:
//
//	wag-gateway serve  -config /etc/wag-gateway/config.yaml
//	wag-gateway check  -config /etc/wag-gateway/config.yaml
//	wag-gateway keygen -alg ES256 > signing.pem
//	wag-gateway version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/cB-Sigma/wag-gateway/config"
	"github.com/cB-Sigma/wag-gateway/signing"
)

// version is set at build time with -ldflags "-X main.version=..."; for
// go install, it is the module version.
var version = "dev"

func init() {
	if bi, ok := debug.ReadBuildInfo(); ok && version == "dev" && strings.HasPrefix(bi.Main.Version, "v") {
		version = bi.Main.Version
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "wag-gateway:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "version":
		fmt.Println(version)
		return nil
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
		alg := fs.String("alg", "ES256", "ES256 or EdDSA")
		if err := fs.Parse(args); err != nil {
			return err
		}
		pem, err := signing.GeneratePEM(*alg)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(pem)
		return err
	case "serve", "check":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		path := fs.String("config", envOr("WAG_CONFIG", "/etc/wag-gateway/config.yaml"), "configuration file (env WAG_CONFIG)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		f, err := config.Load(*path)
		if err != nil {
			return err
		}
		logger := newLogger(f.LogLevel)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		rt, err := config.Build(ctx, f, logger)
		if err != nil {
			return err
		}
		defer rt.Close()
		if cmd == "check" {
			fmt.Println("configuration OK")
			return nil
		}
		return serve(ctx, rt)
	default:
		return fmt.Errorf("unknown command %q (serve, check, keygen, version)", cmd)
	}
}

func serve(ctx context.Context, rt *config.Runtime) error {
	srv := &http.Server{
		Addr:              rt.Listen,
		Handler:           rt.Handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	errc := make(chan error, 1)
	go func() {
		rt.Logger.Info("wag-gateway listening", "addr", rt.Listen, "version", version, "tls", rt.TLS != nil)
		if rt.TLS != nil {
			errc <- srv.ListenAndServeTLS(rt.TLS.CertFile, rt.TLS.KeyFile)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}
	rt.Logger.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), config.ShutdownTimeout())
	defer cancel()
	return srv.Shutdown(sctx)
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
