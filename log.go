package argus

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

// rateLimitInterval is the shortest time between two records of a rateLimit.
const rateLimitInterval = 10 * time.Second

// logger writes records without ever letting a broken slog.Handler reach the
// caller.
type logger struct {
	slog   *slog.Logger
	redact func(string, ...string) string
}

func (l *logger) log(ctx context.Context, level slog.Level, message string, attrs ...slog.Attr) {
	defer func() { _ = recover() }()
	l.slog.LogAttrs(ctx, level, message, attrs...)
}

// rateLimit lets one log record of a kind through per interval and counts the
// others. The zero value is ready to use.
type rateLimit struct {
	next       atomic.Int64 // Unix nanoseconds
	suppressed atomic.Int64
}

// allow reports whether a record may be written at now, and how many were
// suppressed since the last one.
func (l *rateLimit) allow(now time.Time) (suppressed int64, ok bool) {
	next := l.next.Load()
	if now.UnixNano() < next || !l.next.CompareAndSwap(next, now.Add(rateLimitInterval).UnixNano()) {
		l.suppressed.Add(1)
		return 0, false
	}
	return l.suppressed.Swap(0), true
}
