package argus

import (
	"net/url"
	"strings"

	"github.com/panoptid/argus-go/internal/redact"
)

const (
	maxDetailBytes = 256
	maxScanBytes   = redact.MaxScanBytes
)

// newRedactor returns a function that makes third-party text (transport errors,
// problem titles) safe to log: configured secrets, per-call case-insensitive
// tokens, bearer tokens, arg_* keys, and anything that could be a phone number
// are masked, ANSI escapes, control characters and Unicode format characters are
// stripped, and the length is bounded.
//
// The secrets live in the closure, never in a struct field, so that no debug
// printer can reach them through a Client.
func newRedactor(secrets ...string) func(string, ...string) string {
	fn := redact.New(secrets...)
	return func(text string, extraCI ...string) string {
		return fn(text, maxDetailBytes, extraCI...)
	}
}

// sensitiveIPTokens returns the canonical IP, its percent-encoded forms, and
// the trimmed raw input for per-call case-insensitive redaction.
// Note: url.PathEscape leaves ':' unescaped per RFC 3986 pchar, so
// url.QueryEscape is included to match %3A-encoded IPv6 addresses too.
func sensitiveIPTokens(canonical, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	tokens := make([]string, 0, 6)
	add := func(s string) {
		if s == "" {
			return
		}
		for _, existing := range tokens {
			if strings.EqualFold(existing, s) {
				return
			}
		}
		tokens = append(tokens, s)
	}
	add(canonical)
	add(url.PathEscape(canonical))
	add(url.QueryEscape(canonical))
	add(trimmed)
	add(url.PathEscape(trimmed))
	add(url.QueryEscape(trimmed))
	return tokens
}
