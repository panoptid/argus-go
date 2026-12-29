package argus

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	internalredact "github.com/panoptid/argus-go/internal/redact"
)

func TestRedactorParity(t *testing.T) {
	if Redacted != internalredact.Redacted {
		t.Fatalf("Redacted = %q, internal redact.Redacted = %q", Redacted, internalredact.Redacted)
	}
	// Prefix-overlapping secrets must be sorted longest-first regardless of argument order.
	redact := newRedactor("s3cret", "", "s3cret-and-more")
	redactReverse := newRedactor("s3cret-and-more", "s3cret", "")

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "connection refused", "connection refused"},
		{"short secret", "bad s3cret", "bad " + Redacted},
		{"overlapping longer secret", "bad s3cret-and-more", "bad " + Redacted},
		{"bearer case-insensitive", "Authorization: bearer abc.def", "Authorization: Bearer " + Redacted},
		{"arg token standalone", "key arg_live_12345678 failed", "key " + Redacted + " failed"},
		{"arg token in URL path", "GET https://api.example.com/arg_test_abcd-1234_xy/v1", "GET https://api.example.com/" + Redacted + "/v1"},
		{"arg token in query", "token=arg_live_abcdefgh12345678&ok=1", "token=" + Redacted + "&ok=1"},
		{"arg token after underscore", "prefix_arg_live_0123456789abcdef", "prefix_" + Redacted},
		{"arg token after underscore alpha", "prefix_arg_live_abcdefgh", "prefix_" + Redacted},
		{"arg token after percent-encoded space", "Bearer%20arg_live_0123456789abcdef", "Bearer%20" + Redacted},
		{"arg token after percent-encoded equals", "token%3Darg_live_0123456789abcdef", "token%3D" + Redacted},
		{"phone after underscore", "x_0812-0000-0123", "x_" + Redacted},
		{"date-like with extra digit after underscore", "ruleset_2026-12-201", "ruleset_" + Redacted},
		{"E164 plain", "call +12025550100 now", "call " + Redacted + " now"},
		{"formatted intl dashes", "call +62 812-0000-0123 now", "call " + Redacted + " now"},
		{"formatted intl dots", "call +62.812.0000.0123 now", "call " + Redacted + " now"},
		{"formatted intl parens", "call +1 (202) 555-0100 now", "call " + Redacted + " now"},
		{"formatted national parens", "call (202) 555-0100 now", "call " + Redacted + " now"},
		{"formatted ru national", "call 8 (900) 000-01-23 now", "call " + Redacted + " now"},
		{"formatted spaces", "call 0812 0000 0123 now", "call " + Redacted + " now"},
		{"7-digit intl with plus", "call +683 1234 now", "call " + Redacted + " now"},
		{"7-digit intl compact", "call +6831234 now", "call " + Redacted + " now"},
		{"tab-separated phone", "call 0812\t0000\t0123 now", "call " + Redacted + " now"},
		{"unicode dash phone", "call 0812\u20130000\u20130123 now", "call " + Redacted + " now"},
		{"percent-encoded plus digits", "%2B6281200000123", "%2B" + Redacted},
		{"8-plus-4 dashed phone", "call 08120000-0123 now", "call " + Redacted + " now"},
		{"date followed by phone", "2026-12-20 0812-0000-0123", "2026-12-20 " + Redacted},
		{"date-shaped phone invalid month/day", "0812-34-56 7890", Redacted},
		{"underscore date-shaped phone invalid month/day", "_0812-34-56 7890", "_" + Redacted},
		{"date-like prefix with extra digit", "2026-12-201", Redacted},
		{"alnum prefix before spaced phone", "id=abc123 0812-0000-0123", "id=abc123 " + Redacted},
		{"alnum prefix before 8-digit run", "id=abc123-45678901", "id=abc123-" + Redacted},
		{"letter before parenthesized phone", "a(202) 555-0100", "a(" + Redacted},
		{"whitespace controls become spaces", "line\r\nbreak", "line  break"},
		{"ANSI CSI stripped", "\x1b[31merror\x1b[0m", "error"},
		{"ANSI OSC BEL stripped", "\x1b]0;spoofed title\x07safe", "safe"},
		{"ANSI OSC ST stripped", "\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\", "link"},
		{"8-bit CSI stripped", "\u009b31m8-bit csi\u009b0m", "8-bit csi"},
		{"8-bit OSC stripped", "\u009d0;title\u009csafe", "safe"},
		{"Bidi RLO stripped", "evil\u202ecorp", "evilcorp"},
		{"all Bidi Cf stripped", "a\u202ab\u202bc\u202cd\u202de\u202ef\u2066g\u2067h\u2068i\u2069j\u200ek\u200fl\u061cm", "abcdefghijklm"},
		{"astral Cf stripped", "tag\U000E0001ok", "tagok"},
		{"non-whitespace controls stripped", "null\x00bell\x07ok", "nullbellok"},
		{"split secret and phone across ANSI and Cf", "split s3\x1b[31mcret and +1202\u202e5550100", "split " + Redacted + " and " + Redacted},
		{"split arg token across Cf", "tok=arg_\u202elive_abcd1234", "tok=" + Redacted},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := redact(tc.in); got != tc.want {
				t.Errorf("redact(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if got := redactReverse(tc.in); got != tc.want {
				t.Errorf("redactReverse(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRedactorNegativeFalsePositives(t *testing.T) {
	redact := newRedactor("s3cret", "s3cret-and-more")
	preserved := []string{
		"status 503",
		"Connection refused (127.0.0.1:41234)",
		"no route to 203.0.113.42:443",
		"ipv6 2001:db8::1 and [2001:db8::1]:443",
		"dial tcp host:8080: i/o timeout after 1500ms",
		"occurred_at 2026-12-20T12:00:00.000Z is out of range",
		"ts 2026-12-20T12:00:00.123456789Z",
		"ts 2026-12-20T12:00:00+05:30",
		"at 2026-12-20 12:00:00 UTC",
		"wrapped (2026-12-20T12:00:00Z)",
		"ruleset_version 2026-12-11.1",
		"ruleset_2026-12-11.1",
		"snapshot_2026-12-20T12:00:00Z",
		"wrapped (2026-12-11.1)",
		"decision 019b8a14-c210-7d3e-8b1a-4f9e2c1108ab",
		"decision_019b1234-5678-7abc-8def-012345678901",
		"numeric uuid 01912345-6789-7123-8456-123456789012",
		"wrapped uuid (01912345-6789-7123-8456-123456789012)",
		"hash v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5",
		"hash_v1:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef_ok",
		"numeric hash v1:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
		"1048576 bytes in 00:00:10.5",
		"argus-go/1.5.0",
		"UTC+05:30",
		"arg_short",
	}
	for _, text := range preserved {
		if got := redact(text); got != text {
			t.Errorf("false positive redaction:\n in: %q\ngot: %q", text, got)
		}
	}
}

func TestRedactorExtraCI(t *testing.T) {
	redact := newRedactor("s3cret")
	for _, tc := range []struct {
		name   string
		text   string
		tokens []string
		want   string
	}{
		{
			name:   "IPv4 token",
			text:   "GET /v1/netintel/203.0.113.42 failed",
			tokens: sensitiveIPTokens("203.0.113.42", " 203.0.113.42 "),
			want:   "GET /v1/netintel/" + Redacted + " failed",
		},
		{
			name:   "IPv6 case-insensitive and percent-encoded",
			text:   "GET /lookup/2001:DB8::1 and /lookup/2001%3adb8%3a%3a1",
			tokens: sensitiveIPTokens("2001:db8::1", "2001:DB8::1"),
			want:   "GET /lookup/" + Redacted + " and /lookup/" + Redacted,
		},
		{
			name:   "IPv4-mapped IPv6 longest-first",
			text:   "bad ::FFFF:198.51.100.10 and 198.51.100.10",
			tokens: sensitiveIPTokens("198.51.100.10", "::ffff:198.51.100.10"),
			want:   "bad " + Redacted + " and " + Redacted,
		},
		{
			name:   "IP split by Unicode Cf",
			text:   "for 2001:db8:\u202e:1",
			tokens: sensitiveIPTokens("2001:db8::1", "2001:db8::1"),
			want:   "for " + Redacted,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := redact(tc.text, tc.tokens...); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRedactorLinearTimeOnHostileInput(t *testing.T) {
	redact := newRedactor("s3cret")
	start := time.Now()
	for _, unit := range []string{"\u009d", "\u009b", "\x1b]", "\x1b[", "\x1bP"} {
		_ = redact(strings.Repeat(unit, 30_000))
	}
	for _, unit := range []string{
		"-1 ",
		"1 -",
		"1-",
		"1 ",
		"(2026-12-11 ",
		"(01912345-6789-7123-8456-123456789012) ",
	} {
		// Verify internalredact.PhoneLike itself is linear on 24 KiB without relying on maxScanBytes.
		_ = internalredact.PhoneLike("a" + strings.Repeat(unit, (24<<10)/len(unit)))
		// Verify full redact stays fast even on 900 KiB hostile payloads.
		_ = redact("a" + strings.Repeat(unit, (900<<10)/len(unit)))
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("hostile redaction took %s, want linear time", elapsed)
	}

	// Leading ANSI escapes longer than maxScanBytes must not hide a trailing phone or secret.
	prefix := strings.Repeat("\x1b[31m", (maxScanBytes/5)+50)
	if got := redact(prefix + "+12025550100"); got != Redacted {
		t.Errorf("phone behind >maxScanBytes ANSI escapes = %q, want %q", got, Redacted)
	}
	if got := redact(prefix + "s3\x1b[31mcret"); got != Redacted {
		t.Errorf("split secret behind >maxScanBytes ANSI escapes = %q, want %q", got, Redacted)
	}

	// Invisible control/Cf characters before phones in >8 KiB payloads must not leak.
	for _, payload := range []string{
		"tel\x07202-555-0100 " + strings.Repeat("a", maxScanBytes+128),
		"call\u202a202-555-0100 " + strings.Repeat("a", maxScanBytes+128),
		strings.Repeat("\x07", maxScanBytes+128) + "tel\x07202-555-0100",
		strings.Repeat("\u202a", (maxScanBytes/3)+128) + "call\u202a202-555-0100",
	} {
		got := redact(payload)
		if !utf8.ValidString(got) || strings.Contains(got, "202-555-0100") {
			t.Errorf("invisible char before phone leaked in >8 KiB payload: %q", got)
		}
	}

	// Secrets/phones/IPs straddling byte 8192 must not leak when earlier masking shrinks output <256 B.
	for _, tc := range []struct {
		name    string
		payload string
		tokens  []string
		leaks   []string
	}{
		{
			name:    "secret straddle",
			payload: strings.Repeat("1\x07", maxScanBytes-4) + " s3\x07cret",
			leaks:   []string{"s3c", "s3cr", "s3cret"},
		},
		{
			name:    "phone straddle",
			payload: strings.Repeat("1\x07", maxScanBytes-4) + " +1202\u202e5550100",
			leaks:   []string{"+12", "120", "202", "555"},
		},
		{
			name:    "IP straddle",
			payload: strings.Repeat("1\x07", maxScanBytes-4) + " 203.0.\u202e113.42",
			tokens:  sensitiveIPTokens("203.0.113.42", "203.0.113.42"),
			leaks:   []string{"203.", "203.0", "113"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := redact(tc.payload, tc.tokens...)
			if !utf8.ValidString(got) {
				t.Errorf("invalid UTF-8: %q", got)
			}
			for _, leaked := range tc.leaks {
				if strings.Contains(got, leaked) {
					t.Errorf("leaked %q in %q", leaked, got)
				}
			}
		})
	}
}
