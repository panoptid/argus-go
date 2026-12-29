package argus

import (
	"cmp"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxDetailBytes = 256

var (
	// ansiEscapePattern matches ANSI/VT escape sequences: 7-bit/8-bit CSI, OSC,
	// DCS/SOS/PM/APC, and 2-byte Fe escapes.
	ansiEscapePattern = regexp.MustCompile(
		`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])` +
			`|\x9b[0-?]*[ -/]*[@-~]` +
			`|\x9d[^\x07\x1b\x9c\x9d]*(?:\x07|\x1b\\|\x9c)`,
	)
	bearerPattern     = regexp.MustCompile(`(?i)bearer\s+\S+`)
	argTokenPattern   = regexp.MustCompile(`\barg_[A-Za-z0-9_-]{8,}`)
	longDigitsPattern = regexp.MustCompile(`[0-9]{8,}`)

	// phoneScanPattern combines keep-first structured tokens with phone-like
	// patterns in a single linear-time RE2 pass:
	//   1. UUID or versioned entity hash (kept intact)
	//   2. ISO 8601 date or timestamp (kept unless followed by an ASCII digit)
	//   3. '+' and at least seven digits separated by spaces, dashes, dots or parens
	//   4. at least eight digits separated by spaces, dashes or parens (masked unless
	//      preceded by [0-9A-Za-z\-\u2010-\u2015])
	phoneScanPattern = regexp.MustCompile(
		`(\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b|\bv[1-9][0-9]*:[0-9a-f]{64}\b)` +
			`|(\b[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[Tt ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:[Zz]|[+-][0-9]{2}:?[0-9]{2})?\b)?)` +
			`|(\+[0-9](?:[ \x{00A0}\-\x{2010}-\x{2015}.()]{0,3}[0-9]){6,})` +
			`|(\(?[0-9](?:[ \x{00A0}\-\x{2010}-\x{2015}()]{0,3}[0-9]){7,})`,
	)
	phoneFormattedAnchored = regexp.MustCompile(`^\(?[0-9](?:[ \x{00A0}\-\x{2010}-\x{2015}()]{0,3}[0-9]){7,}`)
	safeUUIDAnchored       = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b`)
	safeISODateAnchored    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[Tt ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:[Zz]|[+-][0-9]{2}:?[0-9]{2})?\b)?`)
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
	sorted := make([]string, 0, len(secrets))
	for _, secret := range secrets {
		if secret != "" && !slices.Contains(sorted, secret) {
			sorted = append(sorted, secret)
		}
	}
	// Longest first, in case one secret is a prefix of another.
	slices.SortFunc(sorted, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})

	var replacer *strings.Replacer
	if len(sorted) > 0 {
		pairs := make([]string, 0, 2*len(sorted))
		for _, secret := range sorted {
			pairs = append(pairs, secret, Redacted)
		}
		replacer = strings.NewReplacer(pairs...)
	}

	mask := func(text string, extraCI []string) string {
		if replacer != nil {
			text = replacer.Replace(text)
		}
		for _, token := range extraCI {
			text = replaceIgnoreCaseLower(text, token, Redacted)
		}
		text = bearerPattern.ReplaceAllString(text, "Bearer "+Redacted)
		text = argTokenPattern.ReplaceAllString(text, Redacted)
		return redactPhoneLike(text)
	}

	return func(text string, extraCI ...string) string {
		if text == "" {
			return ""
		}
		ci := normalizeExtraCI(extraCI)
		text = mask(text, ci)
		// Strip terminal escapes, control characters, and Unicode format
		// characters so a secret, IP, or number split by a tab, line feed, ANSI
		// escape, or Bidi override is still caught.
		if sanitized := sanitizeLogText(text); sanitized != text {
			text = mask(sanitized, ci)
		}
		if len(text) > maxDetailBytes {
			text = strings.ToValidUTF8(text[:maxDetailBytes], "") + "..."
		}
		return text
	}
}

// sanitizeLogText strips ANSI/VT escape sequences, non-whitespace control
// characters, and Unicode format characters (Cf, including Bidi overrides).
// Whitespace control characters are replaced with ASCII spaces.
func sanitizeLogText(text string) string {
	if strings.ContainsAny(text, "\x1b\u009b\u009d") {
		text = ansiEscapePattern.ReplaceAllString(text, "")
	}
	text = strings.ToValidUTF8(text, "")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r == '\v' || r == '\f' || r == '\u0085':
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return -1
		default:
			return r
		}
	}, text)
}

func normalizeExtraCI(tokens []string) []string {
	if len(tokens) == 0 {
		return nil
	}
	if len(tokens) == 1 {
		if tokens[0] == "" {
			return nil
		}
		return []string{asciiLower(tokens[0])}
	}
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if tok == "" {
			continue
		}
		lower := asciiLower(tok)
		if !slices.Contains(out, lower) {
			out = append(out, lower)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return out
}

// replaceIgnoreCaseLower replaces every ASCII case-insensitive occurrence of
// lowerToken (which must already be ASCII-lowercased) in text with replacement.
// Because asciiLower maps ASCII A-Z one-byte-to-one-byte and leaves every other
// byte intact, byte offsets in lowerText correspond 1:1 to offsets in text.
func replaceIgnoreCaseLower(text, lowerToken, replacement string) string {
	if lowerToken == "" || len(text) < len(lowerToken) {
		return text
	}
	lowerText := asciiLower(text)
	idx := strings.Index(lowerText, lowerToken)
	if idx < 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	start := 0
	for idx >= 0 {
		b.WriteString(text[start : start+idx])
		b.WriteString(replacement)
		start += idx + len(lowerToken)
		idx = strings.Index(lowerText[start:], lowerToken)
	}
	b.WriteString(text[start:])
	return b.String()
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

func redactPhoneLike(text string) string {
	first := phoneScanPattern.FindStringSubmatchIndex(text)
	if first == nil {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	m := first
	for {
		start, end := pos+m[0], pos+m[1]
		switch {
		case m[2] >= 0:
			// Group 1: UUID or versioned entity hash — keep intact.
			b.WriteString(text[pos:end])
			pos = end

		case m[4] >= 0:
			// Group 2: ISO 8601 date/datetime — keep unless followed by a digit.
			if end == len(text) || !isASCIIDigitByte(text[end]) {
				b.WriteString(text[pos:end])
				pos = end
			} else {
				pos = handleFormattedPhone(text, &b, pos, start, end)
			}

		case m[6] >= 0:
			// Group 3: '+' and >=7 digits — always redact.
			b.WriteString(text[pos:start])
			b.WriteString(Redacted)
			pos = end

		default:
			// Group 4: >=8 digits separated by spaces/dashes/parens.
			// If a leading '(' wraps a UUID or ISO date, keep '(' and let the
			// next iteration preserve the safe token.
			if text[start] == '(' && startsWithSafeToken(text[start+1:]) {
				b.WriteString(text[pos : start+1])
				pos = start + 1
			} else {
				pos = handleFormattedPhone(text, &b, pos, start, end)
			}
		}

		if pos >= len(text) {
			break
		}
		m = phoneScanPattern.FindStringSubmatchIndex(text[pos:])
		if m == nil {
			b.WriteString(text[pos:])
			break
		}
	}
	return b.String()
}

func handleFormattedPhone(text string, b *strings.Builder, pos, start, end int) int {
	if start > 0 {
		prev, _ := utf8.DecodeLastRuneInString(text[:start])
		if isPhoneLeftForbidden(prev) {
			if text[start] == '(' {
				b.WriteString(text[pos : start+1])
				return start + 1
			}
			// Skip the leading digit/dash run attached to the preceding
			// alphanumeric/dash character, still masking any uninterrupted
			// >=8-digit run inside it (matching .NET's [0-9]{8,} branch).
			next := start
			for next < len(text) {
				r, size := utf8.DecodeRuneInString(text[next:])
				if !isDigitOrDash(r) {
					break
				}
				next += size
			}
			if next == start {
				_, size := utf8.DecodeRuneInString(text[start:])
				next = start + size
			}
			b.WriteString(text[pos:start])
			b.WriteString(longDigitsPattern.ReplaceAllString(text[start:next], Redacted))
			return next
		}
	}
	// If we entered from an ISO-date prefix followed by a digit, extend end to
	// cover the full formatted phone run starting at start.
	if end < len(text) && isASCIIDigitByte(text[end]) {
		if ext := phoneFormattedAnchored.FindStringIndex(text[start:]); ext != nil && start+ext[1] > end {
			end = start + ext[1]
		}
	}
	b.WriteString(text[pos:start])
	b.WriteString(Redacted)
	return end
}

func startsWithSafeToken(s string) bool {
	if safeUUIDAnchored.MatchString(s) {
		return true
	}
	if loc := safeISODateAnchored.FindStringIndex(s); loc != nil {
		return loc[1] == len(s) || !isASCIIDigitByte(s[loc[1]])
	}
	return false
}

func isASCIIDigitByte(b byte) bool {
	return b >= '0' && b <= '9'
}

func isPhoneLeftForbidden(r rune) bool {
	return (r >= '0' && r <= '9') ||
		(r >= 'A' && r <= 'Z') ||
		(r >= 'a' && r <= 'z') ||
		r == '-' ||
		(r >= '\u2010' && r <= '\u2015')
}

func isDigitOrDash(r rune) bool {
	return (r >= '0' && r <= '9') || r == '-' || (r >= '\u2010' && r <= '\u2015')
}
