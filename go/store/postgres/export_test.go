package postgres

import "time"

// SetAcquireTimeout shortens the wait for a free connection; the returned function restores it.
func SetAcquireTimeout(d time.Duration) (restore func()) {
	old := acquireTimeout
	acquireTimeout = d
	return func() { acquireTimeout = old }
}
