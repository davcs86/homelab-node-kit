package sessionsvc

import (
	"container/list"
	"slices"
	"sync"
	"time"
)

const (
	maxFailures   = 5
	failureWindow = time.Minute
	// maxTrackedKeys bounds memory. Past it the least recently used key is evicted, even while its attempts
	// are within the window, and that key starts again from zero.
	maxTrackedKeys = 10_000
)

// limiter counts sign-in attempts per key in memory. An attempt counts as a failure from the moment it
// is admitted until release, so concurrent attempts cannot exceed maxFailures.
type limiter struct {
	mu    sync.Mutex
	max   int
	keys  map[string]*list.Element // value is *attempts
	order *list.List               // front: the key whose last attempt is oldest
}

type attempts struct {
	key string
	at  []time.Time
	// reported is when a refusal for this key was last reported; one report per failureWindow.
	reported time.Time
}

func newLimiter(maxKeys int) *limiter {
	return &limiter{max: maxKeys, keys: map[string]*list.Element{}, order: list.New()}
}

// acquire records an attempt at now against every key, unless one of them already holds
// maxFailures within failureWindow; then it records nothing and returns false, with report set for the first such
// refusal of that key in a window.
func (l *limiter) acquire(now time.Time, keys ...string) (ok, report bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if e, found := l.keys[k]; found && l.prune(e, now) >= maxFailures {
			a := e.Value.(*attempts)
			if report = a.reported.IsZero() || !now.Before(a.reported.Add(failureWindow)); report {
				a.reported = now
			}
			return false, report
		}
	}
	for _, k := range keys {
		e, ok := l.keys[k]
		if !ok {
			e = l.order.PushBack(&attempts{key: k})
			l.keys[k] = e
		}
		a := e.Value.(*attempts)
		a.at = append(a.at, now)
		l.order.MoveToBack(e)
	}
	for len(l.keys) > l.max {
		l.remove(l.order.Front())
	}
	return true, false
}

// release withdraws the attempt acquire recorded at at, because it succeeded.
func (l *limiter) release(at time.Time, keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		e, ok := l.keys[k]
		if !ok {
			continue
		}
		a := e.Value.(*attempts)
		if i := slices.IndexFunc(a.at, at.Equal); i >= 0 {
			a.at = slices.Delete(a.at, i, i+1)
		}
		if len(a.at) == 0 {
			l.remove(e)
		}
	}
}

// prune drops attempts older than failureWindow and returns how many remain.
func (l *limiter) prune(e *list.Element, now time.Time) int {
	a := e.Value.(*attempts)
	a.at = slices.DeleteFunc(a.at, func(t time.Time) bool { return !now.Before(t.Add(failureWindow)) })
	return len(a.at)
}

func (l *limiter) remove(e *list.Element) {
	delete(l.keys, e.Value.(*attempts).key)
	l.order.Remove(e)
}
