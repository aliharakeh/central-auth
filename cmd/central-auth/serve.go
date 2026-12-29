package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"central-auth/internal/config"
	"central-auth/internal/store"
	"central-auth/internal/web"
)

// notifyReady tells systemd that both listeners are open, so that NGINX and
// "systemctl restart" wait for them. Without systemd it does nothing.
func notifyReady() error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	c, err := net.Dial("unixgram", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("READY=1"))
	return err
}

// serve runs the service until it is told to stop.
func serve(cfg *config.Config) error {
	st, err := store.Open(cfg.Database, cfg.Idle(), cfg.Max())
	if err != nil {
		return err
	}
	defer st.Close()
	var keys []string
	for _, a := range cfg.Apps {
		keys = append(keys, a.Key)
	}
	if err := st.Migrate(keys); err != nil {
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
	if err := notifyReady(); err != nil {
		slog.Error("tell systemd the service is ready", "err", err)
	}

	// Commands such as "app apply" change the apps while this runs.
	watch := time.NewTicker(time.Second)
	defer watch.Stop()
	broken := ""

	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		if err := st.Prune(); err != nil {
			slog.Error("remove expired data", "err", err)
		}
	wait:
		select {
		case <-tick.C:
		case <-watch.C:
			// A file that cannot be used changes nothing. Say so once.
			err := srv.Reload()
			if err != nil && err.Error() != broken {
				slog.Error("read the changed apps, keeping the old ones", "err", err)
			}
			broken = ""
			if err != nil {
				broken = err.Error()
			}
			goto wait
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
