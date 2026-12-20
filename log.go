package argus

import (
	"context"
	"log/slog"
)

// logger writes records without ever letting a broken slog.Handler reach the
// caller.
type logger struct {
	slog   *slog.Logger
	redact func(string) string
}

func (l *logger) log(ctx context.Context, level slog.Level, message string, attrs ...slog.Attr) {
	defer func() { _ = recover() }()
	l.slog.LogAttrs(ctx, level, message, attrs...)
}
