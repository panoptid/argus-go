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

const (
	maxDetailBytes = 256
	// maxScanBytes bounds how much sanitized text is scanned by the masking
	// passes so even a 1 MiB hostile error payload stays well within timeouts.
	maxScanBytes = 8 << 10
)

var (
	// ansiEscapePattern matches ANSI/VT escape sequences: 7-bit/8-bit CSI, OSC,
	// DCS/SOS/PM/APC, and 2-byte Fe escapes.
	ansiEscapePattern = regexp.MustCompile(
		`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])` +
			`|\x9b[0-?]*[ -/]*[@-~]` +
			`|\x9d[^\x07\x1b\x9c\x9d]*(?:\x07|\x1b\\|\x9c)`,
	)
	bearerPattern   = regexp.MustCompile(`(?i)bearer\s+\S+`)
	argTokenPattern = regexp.MustCompile(`arg_[A-Za-z0-9_-]{8,}`)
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

	exactMask := func(text string, extraCI []string) string {
		if replacer != nil {
			text = replacer.Replace(text)
		}
		for _, token := range extraCI {
			text = replaceIgnoreCaseLower(text, token, Redacted)
		}
		return text
	}

	patternMask := func(text string) string {
		text = bearerPattern.ReplaceAllString(text, "Bearer "+Redacted)
		text = argTokenPattern.ReplaceAllString(text, Redacted)
		return redactPhoneLike(text)
	}

	return func(text string, extraCI ...string) string {
		if text == "" {
			return ""
		}
		ci := normalizeExtraCI(extraCI)
		if len(text) > maxScanBytes {
			text = exactMask(text, ci)
			sanitized, truncated := sanitizeLogTextLimit(text, maxScanBytes)
			text = patternMask(exactMask(sanitized, ci))
			if len(text) > maxDetailBytes {
				return strings.ToValidUTF8(text[:maxDetailBytes], "") + "..."
			}
			if truncated {
				return text + "..."
			}
			return text
		}
		text = patternMask(exactMask(text, ci))
		// Strip terminal escapes, control characters, and Unicode format
		// characters so a secret, IP, or number split by a tab, line feed, ANSI
		// escape, or Bidi override is still caught.
		if sanitized, _ := sanitizeLogTextLimit(text, 0); sanitized != text {
			text = patternMask(exactMask(sanitized, ci))
		}
		if len(text) > maxDetailBytes {
			text = strings.ToValidUTF8(text[:maxDetailBytes], "") + "..."
		}
		return text
	}
}

// sanitizeLogTextLimit strips ANSI/VT escape sequences, non-whitespace control
// characters, invalid UTF-8, and Unicode format characters (Cf, including Bidi
// overrides). Whitespace control characters are replaced with ASCII spaces.
// When maxOut > 0, scanning stops once maxOut bytes of sanitized output have
// been collected, reporting truncated = true if input remained.
func sanitizeLogTextLimit(text string, maxOut int) (string, bool) {
	if strings.ContainsAny(text, "\x1b\u009b\u009d") {
		text = ansiEscapePattern.ReplaceAllString(text, "")
	}
	var b strings.Builder
	dirty := false
	capHint := len(text)
	if maxOut > 0 && capHint > maxOut {
		capHint = maxOut
	}
	initBuilder := func(i int) {
		if !dirty {
			b.Grow(capHint)
			b.WriteString(text[:i])
			dirty = true
		}
	}
	for i := 0; i < len(text); {
		if maxOut > 0 {
			written := i
			if dirty {
				written = b.Len()
			}
			if written >= maxOut {
				if !dirty {
					return text[:i], true
				}
				return b.String(), true
			}
		}
		c := text[i]
		if c < utf8.RuneSelf {
			switch {
			case c >= 0x20 && c != 0x7f:
				if dirty {
					b.WriteByte(c)
				}
			case c == '\r' || c == '\n' || c == '\t' || c == '\v' || c == '\f':
				initBuilder(i)
				b.WriteByte(' ')
			default:
				initBuilder(i)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			initBuilder(i)
			i++
			continue
		}
		switch {
		case r == '\u0085':
			initBuilder(i)
			b.WriteByte(' ')
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			initBuilder(i)
		default:
			if dirty {
				b.WriteString(text[i : i+size])
			}
		}
		i += size
	}
	if !dirty {
		return text, false
	}
	return b.String(), false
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

// redactPhoneLike masks phone-like digit runs in a single linear-time pass
// while preserving UUIDs, versioned entity hashes, ISO 8601 dates/timestamps,
// IP addresses, ports, and durations:
//   - '+' and at least 7 digits separated by spaces, dashes, dots, or parens
//   - any uninterrupted run of at least 8 digits
//   - at least 8 digits separated by spaces, dashes, or parens when not
//     preceded by [0-9A-Za-z\-\u2010-\u2015]
func redactPhoneLike(text string) string {
	var b strings.Builder
	lastWrite := 0
	changed := false
	emitRedacted := func(start, end int) {
		if !changed {
			b.Grow(len(text))
			changed = true
		}
		b.WriteString(text[lastWrite:start])
		b.WriteString(Redacted)
		lastWrite = end
	}

	for i := 0; i < len(text); {
		c := text[i]

		// Keep-first structured tokens when starting on a non-alphanumeric boundary
		// (including '_' so ruleset_2026-12-11.1 and decision_<uuid> stay intact).
		if i == 0 || !isASCIIAlnumByte(text[i-1]) {
			if c == 'v' {
				if end := matchEntityHash(text, i); end > 0 {
					i = end
					continue
				}
			}
			if isHexByte(c) {
				if end := matchUUID(text, i); end > 0 {
					i = end
					continue
				}
			}
			if isASCIIDigitByte(c) {
				if end := matchISODateTime(text, i); end > 0 {
					i = end
					continue
				}
			}
		}

		// Branch 1: '+' and at least 7 digits (dots allowed).
		if c == '+' {
			if i+1 < len(text) && isASCIIDigitByte(text[i+1]) {
				if end, digits := scanPhoneRun(text, i+2, true); 1+digits >= 7 {
					emitRedacted(i, end)
					i = end
					continue
				}
			}
			i++
			continue
		}

		// Branch 3 starting with '(': e.g. "(202) 555-0100".
		if c == '(' {
			if i+1 < len(text) && isASCIIDigitByte(text[i+1]) {
				// Preserve '(' wrapping a UUID or ISO date/timestamp.
				if matchUUID(text, i+1) > 0 || matchISODateTime(text, i+1) > 0 {
					i++
					continue
				}
				if !hasForbiddenPhoneLeft(text, i) {
					if end, digits := scanPhoneRun(text, i+2, false); 1+digits >= 8 {
						emitRedacted(i, end)
						i = end
						continue
					}
				}
			}
			i++
			continue
		}

		// Branch 2 ([0-9]{8,}) and Branch 3 (formatted >=8 digits).
		if isASCIIDigitByte(c) {
			if hasForbiddenPhoneLeft(text, i) {
				j := i + 1
				for j < len(text) && isASCIIDigitByte(text[j]) {
					j++
				}
				if j-i >= 8 {
					emitRedacted(i, j)
				}
				i = j
				continue
			}
			if end, digits := scanPhoneRun(text, i+1, false); 1+digits >= 8 {
				emitRedacted(i, end)
				i = end
				continue
			}
			// Fewer than 8 digits in this formatted run; skip contiguous leading
			// digits (each has a digit on its left and cannot start a new run).
			j := i + 1
			for j < len(text) && isASCIIDigitByte(text[j]) {
				j++
			}
			i = j
			continue
		}

		i++
	}

	if !changed {
		return text
	}
	b.WriteString(text[lastWrite:])
	return b.String()
}

// scanPhoneRun extends past the first digit (ending at pos) across groups of
// 0..3 phone separators followed by a digit, returning the end byte offset and
// the number of additional digits consumed.
func scanPhoneRun(text string, pos int, dots bool) (end int, digits int) {
	end = pos
	for {
		next := end
		for range 3 {
			if next >= len(text) {
				break
			}
			r, size := utf8.DecodeRuneInString(text[next:])
			if !isPhoneSeparator(r, dots) {
				break
			}
			next += size
		}
		if next >= len(text) || !isASCIIDigitByte(text[next]) {
			return end, digits
		}
		end = next + 1
		digits++
	}
}

func matchUUID(text string, i int) int {
	const uuidLen = 36
	if i+uuidLen > len(text) {
		return 0
	}
	if text[i+8] != '-' || text[i+13] != '-' || text[i+18] != '-' || text[i+23] != '-' {
		return 0
	}
	for k := 0; k < uuidLen; k++ {
		if k == 8 || k == 13 || k == 18 || k == 23 {
			continue
		}
		if !isHexByte(text[i+k]) {
			return 0
		}
	}
	end := i + uuidLen
	if end < len(text) && isASCIIAlnumByte(text[end]) {
		return 0
	}
	return end
}

func matchEntityHash(text string, i int) int {
	// v[1-9][0-9]*:[0-9a-f]{64}
	if i+67 > len(text) || text[i] != 'v' || text[i+1] < '1' || text[i+1] > '9' {
		return 0
	}
	j := i + 2
	for j < len(text) && isASCIIDigitByte(text[j]) {
		j++
	}
	if j >= len(text) || text[j] != ':' || j+1+64 > len(text) {
		return 0
	}
	for k := j + 1; k < j+1+64; k++ {
		c := text[k]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return 0
		}
	}
	end := j + 1 + 64
	if end < len(text) && isASCIIAlnumByte(text[end]) {
		return 0
	}
	return end
}

func matchISODateTime(text string, i int) int {
	if i+10 > len(text) {
		return 0
	}
	if !isASCIIDigitByte(text[i]) || !isASCIIDigitByte(text[i+1]) ||
		!isASCIIDigitByte(text[i+2]) || !isASCIIDigitByte(text[i+3]) ||
		text[i+4] != '-' ||
		!isASCIIDigitByte(text[i+5]) || !isASCIIDigitByte(text[i+6]) ||
		text[i+7] != '-' ||
		!isASCIIDigitByte(text[i+8]) || !isASCIIDigitByte(text[i+9]) {
		return 0
	}
	dateEnd := i + 10
	if dateEnd < len(text) && isASCIIDigitByte(text[dateEnd]) {
		return 0
	}
	// Optional time component: [Tt ]HH:MM(:SS(.frac{1,9})?)?(Z|z|[+-]HH:?MM)?\b
	if dateEnd+6 <= len(text) &&
		(text[dateEnd] == 'T' || text[dateEnd] == 't' || text[dateEnd] == ' ') &&
		isASCIIDigitByte(text[dateEnd+1]) && isASCIIDigitByte(text[dateEnd+2]) &&
		text[dateEnd+3] == ':' &&
		isASCIIDigitByte(text[dateEnd+4]) && isASCIIDigitByte(text[dateEnd+5]) {
		tEnd := dateEnd + 6
		if tEnd+3 <= len(text) && text[tEnd] == ':' && isASCIIDigitByte(text[tEnd+1]) && isASCIIDigitByte(text[tEnd+2]) {
			tEnd += 3
			if tEnd+2 <= len(text) && text[tEnd] == '.' && isASCIIDigitByte(text[tEnd+1]) {
				fEnd := tEnd + 2
				for fEnd < len(text) && fEnd-(tEnd+1) < 9 && isASCIIDigitByte(text[fEnd]) {
					fEnd++
				}
				tEnd = fEnd
			}
		}
		tzEnd := tEnd
		if tEnd < len(text) && (text[tEnd] == 'Z' || text[tEnd] == 'z') {
			tzEnd = tEnd + 1
		} else if tEnd+5 <= len(text) && (text[tEnd] == '+' || text[tEnd] == '-') &&
			isASCIIDigitByte(text[tEnd+1]) && isASCIIDigitByte(text[tEnd+2]) {
			if tEnd+6 <= len(text) && text[tEnd+3] == ':' && isASCIIDigitByte(text[tEnd+4]) && isASCIIDigitByte(text[tEnd+5]) {
				tzEnd = tEnd + 6
			} else if isASCIIDigitByte(text[tEnd+3]) && isASCIIDigitByte(text[tEnd+4]) {
				tzEnd = tEnd + 5
			}
		}
		if tzEnd > tEnd && (tzEnd == len(text) || !isASCIIWordByte(text[tzEnd])) {
			return tzEnd
		}
		if tEnd == len(text) || !isASCIIWordByte(text[tEnd]) {
			return tEnd
		}
	}
	return dateEnd
}

func hasForbiddenPhoneLeft(text string, i int) bool {
	if i == 0 {
		return false
	}
	c := text[i-1]
	if c < utf8.RuneSelf {
		return isASCIIAlnumByte(c) || c == '-'
	}
	r, _ := utf8.DecodeLastRuneInString(text[:i])
	return r >= '\u2010' && r <= '\u2015'
}

func isASCIIDigitByte(b byte) bool {
	return b >= '0' && b <= '9'
}

func isASCIIAlnumByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isASCIIWordByte(b byte) bool {
	return isASCIIAlnumByte(b) || b == '_'
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isPhoneSeparator(r rune, dots bool) bool {
	return r == ' ' || r == '\u00a0' || r == '-' || r == '(' || r == ')' ||
		(r >= '\u2010' && r <= '\u2015') || (dots && r == '.')
}
