// authd is the central authentication service.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"central-auth/internal/config"
	"central-auth/internal/store"
	"central-auth/internal/web"
)

func main() {
	path := flag.String("config", "/etc/central-auth/config.json", "configuration file")
	flag.Parse()
	if err := run(*path); err != nil {
		slog.Error("authd stopped", "err", err)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.Database, cfg.Idle(), cfg.Max())
	if err != nil {
		return err
	}
	defer st.Close()
	var keys []string
	for _, a := range cfg.Apps {
		keys = append(keys, a.Key)
	}
	if err := st.Seed(keys); err != nil {
		return err
	}
	srv, err := web.New(cfg, st)
	if err != nil {
		return err
	}
	if cfg.DevHTTP {
		slog.Warn("dev_http is on: cookies are not secure, use this only on your own computer")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	failed := make(chan error, 2)
	var servers []*http.Server
	for _, l := range []struct {
		addr string
		h    http.Handler
	}{{cfg.PublicListen, srv.Public()}, {cfg.VerifyListen, srv.Verify()}} {
		ln, err := config.Listen(l.addr)
		if err != nil {
			return err
		}
		hs := &http.Server{Handler: l.h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
		servers = append(servers, hs)
		go func() { failed <- hs.Serve(ln) }()
		slog.Info("listening", "address", l.addr)
	}

	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		if err := st.Prune(); err != nil {
			slog.Error("remove expired data", "err", err)
		}
		select {
		case <-tick.C:
		case err := <-failed:
			return err
		case <-ctx.Done():
			end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var errs []error
			for _, hs := range servers {
				errs = append(errs, hs.Shutdown(end))
			}
			return errors.Join(errs...)
		}
	}
}
