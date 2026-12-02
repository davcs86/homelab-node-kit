// Package health serves /healthz.
package health

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// Check is one named readiness probe.
type Check struct {
	Name string
	Func func(context.Context) error
}

const checkTimeout = 5 * time.Second

// Handler serves GET /healthz: 200 when every check passes, otherwise 503 naming the failed checks.
// A check's error is never sent: it may carry a connection string.
func Handler(checks ...Check) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
		defer cancel()
		failed := []string{}
		for _, c := range checks {
			if err := c.Func(ctx); err != nil {
				failed = append(failed, c.Name)
			}
		}
		body := map[string]any{"status": "ok"}
		status := http.StatusOK
		if len(failed) > 0 {
			body = map[string]any{"status": "failing", "failed": failed}
			status = http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	})
	return mux
}
