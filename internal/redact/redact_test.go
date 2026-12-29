package redact

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestDateShapedPhonesAndISODates(t *testing.T) {
	r := New()
	redactedCases := []struct {
		name string
		in   string
		want string
	}{
		{"invalid month and day phone", "0812-34-56 7890", Redacted},
		{"underscore date-shaped phone", "_0812-34-56 7890", "_" + Redacted},
		{"parenthesized date-shaped phone", "(0812-34-56 7890)", Redacted + ")"},
		{"month 00 phone", "0812-00-01 7890", Redacted},
		{"month 13 phone", "0812-13-01 7890", Redacted},
		{"day 00 phone", "0812-12-00 7890", Redacted},
		{"day 32 phone", "0812-12-32 7890", Redacted},
		{"real ISO date followed by date-shaped phone", "2026-12-11 0812-34-56 7890", "2026-12-11 " + Redacted},
	}
	for _, tc := range redactedCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := r(tc.in, 256); got != tc.want {
				t.Errorf("redact(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	preserved := []string{
		"2026-12-11",
		"ruleset_2026-12-11.1",
		"2026-01-31T23:59:59Z",
		"snapshot_2026-12-20T12:00:00Z",
		"(2026-12-11.1)",
	}
	for _, in := range preserved {
		if got := r(in, 256); got != in {
			t.Errorf("false positive redaction: in=%q got=%q", in, got)
		}
	}
}

func TestOverScanLimitInvisibleCharBeforePhone(t *testing.T) {
	r := New("s3cret")
	cases := []struct {
		name     string
		in       string
		want     string
		noLeaks  []string
		exactOut bool
	}{
		{
			name:     "BEL before phone at start of >8 KiB payload",
			in:       "tel\x07202-555-0100 " + strings.Repeat("a", MaxScanBytes+200),
			noLeaks:  []string{"202-555-0100", "202", "555", "0100"},
			exactOut: false,
		},
		{
			name:     "Unicode Cf before phone at start of >8 KiB payload",
			in:       "call\u202a202-555-0100 " + strings.Repeat("a", MaxScanBytes+200),
			noLeaks:  []string{"202-555-0100", "202", "555", "0100"},
			exactOut: false,
		},
		{
			name:     "BEL before phone after >8 KiB BELs",
			in:       strings.Repeat("\x07", MaxScanBytes+200) + "tel\x07202-555-0100",
			want:     "tel" + Redacted,
			noLeaks:  []string{"202-555-0100", "202", "555", "0100"},
			exactOut: true,
		},
		{
			name:     "Unicode Cf before phone after >8 KiB Cf runes",
			in:       strings.Repeat("\u202a", (MaxScanBytes/3)+200) + "call\u202a202-555-0100",
			want:     "call" + Redacted,
			noLeaks:  []string{"202-555-0100", "202", "555", "0100"},
			exactOut: true,
		},
		{
			name:     "arg token with 8 digits in >8 KiB payload stays fully redacted",
			in:       "arg_12345678 " + strings.Repeat("a", MaxScanBytes+200),
			noLeaks:  []string{"arg_", "12345678"},
			exactOut: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, limit := range []int{256, 300} {
				got := r(tc.in, limit)
				if !utf8.ValidString(got) {
					t.Errorf("limit=%d produced invalid UTF-8: %q", limit, got)
				}
				if tc.exactOut && got != tc.want {
					t.Errorf("limit=%d got %q, want %q", limit, got, tc.want)
				}
				for _, leaked := range tc.noLeaks {
					if strings.Contains(got, leaked) {
						t.Errorf("limit=%d leaked %q in %q", limit, leaked, got)
					}
				}
			}
		})
	}
}

func TestOverScanLimitStraddleDoesNotLeak(t *testing.T) {
	longSecret := "sec_" + strings.Repeat("q", 96) // 100 bytes > minTailDropBytes (64)
	r := New("s3cret", longSecret)

	// Shrinkable prefix: digits split by BEL do not match before sanitization,
	// become one contiguous digit run during sanitization, and collapse to Redacted
	// in the second masking pass, pulling byte 8192 inside the 256/300 B window.
	makeStraddle := func(prefix string, tail string) string {
		// Each "1\x07" emits 1 byte ("1") during sanitization.
		// Place tail so it straddles sanitized byte MaxScanBytes.
		padCount := MaxScanBytes - len(prefix) - 4
		return prefix + strings.Repeat("1\x07", padCount) + tail
	}

	cases := []struct {
		name    string
		in      string
		extraCI []string
		leaks   []string
	}{
		{
			name:  "secret straddling 8 KiB shrinks below 256 B",
			in:    makeStraddle("", " s3\x07cret"),
			leaks: []string{"s3c", "s3cr", "s3cret"},
		},
		{
			name:  "secret straddling 8 KiB with benign prefix landing near 256 B",
			in:    makeStraddle("err: "+strings.Repeat("a", 235)+" ", " s3\x07cret"),
			leaks: []string{"s3c", "s3cr", "s3cret"},
		},
		{
			name:  "phone straddling 8 KiB shrinks below 256 B",
			in:    makeStraddle("", " +1202\u202e5550100"),
			leaks: []string{"+12", "120", "202", "555"},
		},
		{
			name:    "IP straddling 8 KiB shrinks below 256 B",
			in:      makeStraddle("", " 203.0.\u202e113.42"),
			extraCI: []string{"203.0.113.42"},
			leaks:   []string{"203.", "203.0", "113"},
		},
		{
			name:  "arg token straddling 8 KiB shrinks below 256 B",
			in:    makeStraddle("", " arg_\x07live_12345678"),
			leaks: []string{"arg_", "live_"},
		},
		{
			name:  "100-byte secret straddling 8 KiB drops longestSecret tail",
			in:    "err: " + strings.Repeat("1\x07", MaxScanBytes-5-80) + longSecret[:80] + "\x07" + longSecret[80:],
			leaks: []string{"sec_", "qqqq"},
		},
		{
			name:  "split Bearer token shrinking below 256 B with straddling secret",
			in:    "Bearer\x07 " + strings.Repeat("x", MaxScanBytes-12) + " s3\x07cret",
			leaks: []string{"s3c", "s3cr", "s3cret"},
		},
		{
			name:  "UTF-8 multi-byte rune at tail-drop boundary stays valid UTF-8",
			in:    makeStraddle("err: "+strings.Repeat("é", 40)+" ", " s3\x07cret"),
			leaks: []string{"s3c", "s3cr", "s3cret"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, limit := range []int{256, 300} {
				got := r(tc.in, limit, tc.extraCI...)
				if !utf8.ValidString(got) {
					t.Errorf("limit=%d invalid UTF-8: %q", limit, got)
				}
				if !strings.HasSuffix(got, "...") {
					t.Errorf("limit=%d expected truncation suffix in %q", limit, got)
				}
				for _, leaked := range tc.leaks {
					if strings.Contains(got, leaked) {
						t.Errorf("limit=%d leaked %q in %q", limit, leaked, got)
					}
				}
			}
		})
	}
}

func TestLinearTimeOn900KiBHostileInputs(t *testing.T) {
	r := New("s3cret")
	start := time.Now()
	for _, unit := range []string{
		"-1 ",
		"1 -",
		"1-",
		"1 ",
		"(2026-12-11 ",
		"(01912345-6789-7123-8456-123456789012) ",
		"Bearer a ",
		"arg_",
		"tel\x07202-555-0100 ",
		"\x1b[",
	} {
		payload := "a" + strings.Repeat(unit, (900<<10)/len(unit))
		got := r(payload, 256)
		if !utf8.ValidString(got) {
			t.Errorf("unit %q produced invalid UTF-8", unit)
		}
	}
	for _, unit := range []string{"\x1b]", "\x1bP", "\u009b", "\u009d"} {
		payload := "a" + strings.Repeat(unit, (64<<10)/len(unit))
		got := r(payload, 256)
		if !utf8.ValidString(got) {
			t.Errorf("ANSI unit %q produced invalid UTF-8", unit)
		}
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("900 KiB hostile redaction took %s, want linear time", elapsed)
	}
}

func TestUnlimitedAndExtraCIRedaction(t *testing.T) {
	r := New("s3cret", "s3cret-long", "")
	if got := r("", 256); got != "" {
		t.Errorf("empty input = %q", got)
	}
	longURL := "https://api.example.com/" + strings.Repeat("p", 400) + "/arg_live_12345678/s3cret-long"
	got := r(longURL, 0)
	want := "https://api.example.com/" + strings.Repeat("p", 400) + "/" + Redacted + "/" + Redacted
	if got != want {
		t.Errorf("unlimited redact mismatch:\ngot:  %q\nwant: %q", got, want)
	}
	if got := r("hit 2001:DB8::1 and 198.51.100.10", 256, "", "198.51.100.10", "2001:db8::1", "2001:DB8::1"); got != "hit "+Redacted+" and "+Redacted {
		t.Errorf("extraCI = %q", got)
	}
	if got := r("only 203.0.113.42", 256, "203.0.113.42"); got != "only "+Redacted {
		t.Errorf("single extraCI = %q", got)
	}
	if got := r("only 203.0.113.42", 256, ""); got != "only 203.0.113.42" {
		t.Errorf("empty extraCI = %q", got)
	}
	// Very long secret exceeding MaxScanBytes split across scan boundary drops cleanly without panic.
	hugeSecret := strings.Repeat("z", MaxScanBytes+128)
	rHuge := New(hugeSecret)
	splitHuge := hugeSecret[:4000] + "\x07" + hugeSecret[4000:]
	if got := rHuge(splitHuge, 256); got != "..." {
		t.Errorf("huge split secret = %q, want %q", got, "...")
	}
}

func TestANSIEscapeVariantsAndControlSequences(t *testing.T) {
	r := New("s3cret")
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"DCS with ST", "\x1bP1$r0m\x1b\\ok", "ok"},
		{"unterminated DCS Fe fallback", "\x1bPok", "ok"},
		{"2-byte Fe escape", "\x1bMok", "ok"},
		{"bare ESC before digit", "\x1b7ok", "7ok"},
		{"unterminated OSC Fe fallback", "\x1b]ok", "ok"},
		{"8-bit OSC with ST", "\u009d0;title\x1b\\ok", "ok"},
		{"8-bit OSC with BEL", "\u009d0;title\x07ok", "ok"},
		{"NEL whitespace control", "a\u0085b", "a b"},
		{"invalid UTF-8 stripped", "a\xff\xfeb", "ab"},
		{"Bearer with multiple spaces and tabs", "auth: BeArEr\t \ntoken123 end", "auth: Bearer " + Redacted + " end"},
		{"short arg_ preserved", "arg_1234567 ok", "arg_1234567 ok"},
		{"nested arg_ token masked", "arg_arg_12345678", Redacted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := r(tc.in, 256); got != tc.want {
				t.Errorf("r(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// Whatever strips an invisible character from the middle of a secret, token, or
// phone number must not leave the part after it readable, for any input size.
func TestSplitValuesAreMaskedWhole(t *testing.T) {
	const key = "arg_test_0123456789abcdefghijkl"
	mask := New(key, "hmac-12345678-value-000")
	for _, brk := range []string{"\x07", "\x1b[31m", "\u202a", "\x1b]0;t\x07"} {
		for _, tc := range []struct{ in, want string }{
			{key[:20] + brk + key[20:], Redacted},
			{"token arg_live_0123456789" + brk + "abcdefSUFFIX", "token " + Redacted},
			{"hmac-12345678" + brk + "-value-000", Redacted},
			{"call +1202555" + brk + "0100 now", "call " + Redacted + " now"},
			{"call 08120000" + brk + "0123 now", "call " + Redacted + " now"},
			{"tel" + brk + "202-555-0100", "tel" + Redacted},
			{"a1" + brk + "202-555-0100", "a1" + Redacted},
			{"x-" + brk + "(202) 555-0100", "x-" + Redacted},
			{"Bearer abc" + brk + "defSUFFIX", "Bearer " + Redacted},
		} {
			if got := mask(tc.in, 256); got != tc.want {
				t.Errorf("mask(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if got := mask(strings.Repeat(brk, 9000)+tc.in, 256); got != tc.want {
				t.Errorf("mask(>8 KiB before %q) = %q, want %q", tc.in, got, tc.want)
			}
			if got := mask(tc.in+" "+strings.Repeat("a", 9000), 256); !strings.HasPrefix(got, tc.want+" aaa") {
				t.Errorf("mask(%q before >8 KiB) = %q, want prefix %q", tc.in, got, tc.want)
			}
		}
	}
}

// Masking digits inside a secret cut at MaxScanBytes lengthens it; the tail to
// discard must be measured before that, or its first bytes survive.
func TestStraddlingSecretWithDigitRunsIsDiscarded(t *testing.T) {
	secret := strings.Repeat("Q12345678Z", 7)
	got := New(secret)(strings.Repeat("1\x07", MaxScanBytes-69)+secret[:5]+"\x07"+secret[5:], 256)
	if strings.ContainsAny(got, "QZ") {
		t.Errorf("start of a straddling secret leaked: %q", got)
	}
}
