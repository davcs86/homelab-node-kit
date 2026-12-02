// Package app is a service's entry point: subcommands, signals, JSON logs and graceful shutdown.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// shutdownTimeout stays under the 10 s a container runtime waits before it kills the process.
const shutdownTimeout = 8 * time.Second

// Spec is what a service plugs into Run.
type Spec struct {
	// Args are the command-line arguments without the program name, for example os.Args[1:].
	Args []string
	// Stdout receives the JSON logs; nil means os.Stdout.
	Stdout io.Writer
	// Serve builds the servers to run; Run starts them, over TLS when TLSConfig is set, and shuts them down.
	Serve   func(ctx context.Context, log *slog.Logger) ([]*http.Server, error)
	Admin   func(ctx context.Context, args []string) error
	Migrate func(ctx context.Context) error
}

// Run dispatches the subcommand in spec.Args (serve, admin or migrate) and returns when it is
// done, or for serve, once ctx ends or SIGINT or SIGTERM arrives and the servers have stopped.
func Run(ctx context.Context, spec Spec) error {
	out := spec.Stdout
	if out == nil {
		out = os.Stdout
	}
	log := slog.New(slog.NewJSONHandler(out, nil))
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(spec.Args) == 0 {
		return errors.New("usage: serve | admin <verb> | migrate")
	}
	var err error
	switch cmd := spec.Args[0]; {
	case cmd == "serve" && spec.Serve != nil:
		err = serve(ctx, log, spec.Serve)
	case cmd == "admin" && spec.Admin != nil:
		err = spec.Admin(ctx, spec.Args[1:])
	case cmd == "migrate" && spec.Migrate != nil:
		err = spec.Migrate(ctx)
	default:
		return fmt.Errorf("unknown or unavailable subcommand %q; usage: serve | admin <verb> | migrate", cmd)
	}
	if err != nil {
		// The error is returned, never logged: it may embed a DSN or token.
		log.Error("exit: command failed", slog.String("command", spec.Args[0]))
		return err
	}
	log.Info("exit", slog.String("command", spec.Args[0]))
	return nil
}

func serve(ctx context.Context, log *slog.Logger, build func(context.Context, *slog.Logger) ([]*http.Server, error)) error {
	servers, err := build(ctx, log)
	if err != nil {
		return err
	}
	failed := make(chan error, len(servers))
	for _, s := range servers {
		ln, err := net.Listen("tcp", s.Addr)
		if err != nil {
			shutdown(servers)
			return fmt.Errorf("listen on %s: %w", s.Addr, err)
		}
		log.Info("listening", slog.String("addr", ln.Addr().String()))
		go func() {
			serve := s.Serve
			if s.TLSConfig != nil {
				serve = func(ln net.Listener) error { return s.ServeTLS(ln, "", "") }
			}
			if err := serve(ln); !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		}()
	}
	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	return errors.Join(err, shutdown(servers))
}

func shutdown(servers []*http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var errs []error
	for _, s := range servers {
		if err := s.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
