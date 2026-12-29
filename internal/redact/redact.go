// Package redact sanitizes third-party text (transport errors, problem titles,
// and CLI diagnostics) so configured secrets, per-call case-insensitive tokens,
// bearer tokens, arg_* keys, and phone-like digit runs never reach logs or
// terminal output.
package redact

import (
	"cmp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// Redacted replaces secrets, tokens, and phone-like sequences.
	Redacted = "***REDACTED***"

	// MaxScanBytes bounds how much sanitized text is scanned by the masking
	// passes when output length is bounded, so even a 1 MiB hostile error
	// payload stays well within timeouts.
	MaxScanBytes = 8 << 10

	// minTailDropBytes is the minimum tail window discarded when a >MaxScanBytes
	// payload is truncated during sanitization, covering phone runs, IP tokens,
	// bearer prefixes, and arg_* prefixes that could straddle the scan boundary.
	minTailDropBytes = 64
)

// New returns a redactor function that masks configured secrets, per-call
// case-insensitive tokens, bearer tokens, arg_* keys, and phone-like digit runs,
// strips ANSI escapes, control characters, and Unicode format characters, and
// caps output to maxBytes (when maxBytes > 0) with a "..." suffix.
//
// Configured secrets live in the closure, never in a struct field, so no debug
// printer can inspect them through a caller's struct.
func New(secrets ...string) func(text string, maxBytes int, extraCI ...string) string {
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

	longestSecret := 0
	var replacer *strings.Replacer
	if len(sorted) > 0 {
		longestSecret = len(sorted[0])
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
		text = maskBearerTokens(text)
		text = maskArgTokens(text)
		return PhoneLike(text)
	}

	return func(text string, maxBytes int, extraCI ...string) string {
		if text == "" {
			return ""
		}
		ci := normalizeExtraCI(extraCI)
		if maxBytes > 0 && len(text) > MaxScanBytes {
			text = exactMask(text, ci)
			// Sanitize at most MaxScanBytes printable bytes while collapsing
			// each run of stripped invisible control/ANSI/Cf characters into a
			// single NUL sentinel (which can never appear as a printable byte).
			// That keeps pattern/phone scanning bounded to <= 2*MaxScanBytes
			// even on 1 MiB hostile inputs while still preserving boundaries
			// before phone numbers (e.g. "tel\x07202-555-0100" and
			// "call\u202a202-555-0100") during Pass 1 before stripping NULs for
			// Pass 2.
			sanitized, hasBreaks, truncated := sanitizeLogTextLimit(text, MaxScanBytes, true)
			if hasBreaks {
				text = patternMask(sanitized)
				text = strings.ReplaceAll(text, "\x00", "")
				text = patternMask(exactMask(text, ci))
			} else {
				text = patternMask(exactMask(sanitized, ci))
			}
			if truncated {
				// Discard a safe tail window so a secret, IP, or phone split
				// across byte MaxScanBytes cannot survive when earlier masking
				// shrinks the sanitized prefix near or below maxBytes.
				tail := max(minTailDropBytes, longestSecret)
				if len(ci) > 0 && len(ci[0]) > tail {
					tail = len(ci[0])
				}
				keep := len(text) - tail
				if keep < 0 {
					keep = 0
				}
				text = strings.ToValidUTF8(text[:keep], "")
			}
			if len(text) > maxBytes {
				return strings.ToValidUTF8(text[:maxBytes], "") + "..."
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
		if sanitized, _, _ := sanitizeLogTextLimit(text, 0, false); sanitized != text {
			text = patternMask(exactMask(sanitized, ci))
		}
		if maxBytes > 0 && len(text) > maxBytes {
			text = strings.ToValidUTF8(text[:maxBytes], "") + "..."
		}
		return text
	}
}

// maskBearerTokens replaces every ASCII case-insensitive "bearer\s+\S+" match
// with "Bearer ***REDACTED***" in a single linear-time pass.
func maskBearerTokens(text string) string {
	if len(text) < 8 {
		return text
	}
	nextb := strings.IndexByte(text, 'b')
	nextB := strings.IndexByte(text, 'B')
	if nextb < 0 && nextB < 0 {
		return text
	}
	var b strings.Builder
	lastWrite := 0
	changed := false
	for i := 0; i+7 < len(text); {
		if nextb >= 0 && nextb < i {
			if rel := strings.IndexByte(text[i:], 'b'); rel >= 0 {
				nextb = i + rel
			} else {
				nextb = -1
			}
		}
		if nextB >= 0 && nextB < i {
			if rel := strings.IndexByte(text[i:], 'B'); rel >= 0 {
				nextB = i + rel
			} else {
				nextB = -1
			}
		}
		switch {
		case nextb < 0 && nextB < 0:
			i = len(text)
			continue
		case nextb < 0:
			i = nextB
		case nextB < 0:
			i = nextb
		default:
			i = min(nextb, nextB)
		}
		if i+7 >= len(text) {
			break
		}
		if (text[i+1]|0x20) == 'e' &&
			(text[i+2]|0x20) == 'a' &&
			(text[i+3]|0x20) == 'r' &&
			(text[i+4]|0x20) == 'e' &&
			(text[i+5]|0x20) == 'r' &&
			isASCIISpaceByte(text[i+6]) {
			j := i + 7
			for j < len(text) && isASCIISpaceByte(text[j]) {
				j++
			}
			if j < len(text) {
				for j < len(text) && !isASCIISpaceByte(text[j]) {
					j++
				}
				if !changed {
					b.Grow(len(text))
					changed = true
				}
				b.WriteString(text[lastWrite:i])
				b.WriteString("Bearer ")
				b.WriteString(Redacted)
				lastWrite = j
				i = j
				continue
			}
		}
		i++
	}
	if !changed {
		return text
	}
	b.WriteString(text[lastWrite:])
	return b.String()
}

// maskArgTokens replaces every "arg_[A-Za-z0-9_-]{8,}" match with Redacted in
// linear time.
func maskArgTokens(text string) string {
	idx := strings.Index(text, "arg_")
	if idx < 0 {
		return text
	}
	var b strings.Builder
	lastWrite := 0
	changed := false
	pos := 0
	for {
		rel := strings.Index(text[pos:], "arg_")
		if rel < 0 {
			break
		}
		start := pos + rel
		end := start + 4
		for end < len(text) && isArgTokenByte(text[end]) {
			end++
		}
		if end-(start+4) >= 8 {
			if !changed {
				b.Grow(len(text))
				changed = true
			}
			b.WriteString(text[lastWrite:start])
			b.WriteString(Redacted)
			lastWrite = end
		}
		pos = end
	}
	if !changed {
		return text
	}
	b.WriteString(text[lastWrite:])
	return b.String()
}

// sanitizeLogTextLimit strips ANSI/VT escape sequences (7-bit/8-bit CSI, OSC,
// DCS/SOS/PM/APC, and 2-byte Fe escapes), non-whitespace control characters,
// invalid UTF-8, and Unicode format characters (Cf, including Bidi overrides).
// Whitespace control characters are replaced with ASCII spaces. When maxOut > 0,
// scanning stops once maxOut printable bytes have been collected, reporting
// truncated = true if input remained. When markBreaks is true, each maximal run
// of stripped invisible characters is collapsed into a single '\x00' sentinel
// (not counted toward maxOut) and hasBreaks is reported as true.
func sanitizeLogTextLimit(text string, maxOut int, markBreaks bool) (string, bool, bool) {
	var out []byte
	dirty := false
	printed := 0
	hasBreaks := false
	lastWasBreak := false
	capHint := len(text)
	if maxOut > 0 && capHint > maxOut {
		capHint = maxOut
	}
	initOut := func(i int) {
		if !dirty {
			out = make([]byte, i, capHint)
			copy(out, text[:i])
			dirty = true
		}
	}
	emitBreak := func(i int) {
		initOut(i)
		if markBreaks && !lastWasBreak {
			out = append(out, 0)
			hasBreaks = true
			lastWasBreak = true
		}
	}
	for i := 0; i < len(text); {
		if maxOut > 0 && printed >= maxOut {
			if !dirty {
				return text[:i], false, true
			}
			return string(out), hasBreaks, true
		}
		c := text[i]
		if c < utf8.RuneSelf {
			if c == 0x1b {
				emitBreak(i)
				if end := match7BitANSI(text, i); end > i {
					i = end
					continue
				}
				i++
				continue
			}
			switch {
			case c >= 0x20 && c != 0x7f:
				if dirty {
					out = append(out, c)
				}
				printed++
				lastWasBreak = false
			case c == '\r' || c == '\n' || c == '\t' || c == '\v' || c == '\f':
				initOut(i)
				out = append(out, ' ')
				printed++
				lastWasBreak = false
			default:
				emitBreak(i)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			emitBreak(i)
			i++
			continue
		}
		if r == '\u009b' {
			emitBreak(i)
			if end := matchCSIBody(text, i+size); end > 0 {
				i = end
				continue
			}
			i += size
			continue
		}
		if r == '\u009d' {
			emitBreak(i)
			if end := match8BitOSCBody(text, i+size); end > 0 {
				i = end
				continue
			}
			i += size
			continue
		}
		switch {
		case r == '\u0085':
			initOut(i)
			out = append(out, ' ')
			printed++
			lastWasBreak = false
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			emitBreak(i)
		default:
			if dirty {
				out = append(out, text[i:i+size]...)
			}
			printed += size
			lastWasBreak = false
		}
		i += size
	}
	if !dirty {
		return text, false, false
	}
	return string(out), hasBreaks, false
}

// match7BitANSI matches a 7-bit ANSI/VT escape starting at text[i] == 0x1b:
// CSI, OSC, DCS/SOS/PM/APC, or 2-byte Fe escape. Returns the exclusive end
// offset on match, or 0 if only the bare ESC byte should be dropped.
func match7BitANSI(text string, i int) int {
	if i+1 >= len(text) {
		return 0
	}
	next := text[i+1]
	switch next {
	case '[':
		return matchCSIBody(text, i+2)
	case ']':
		j := i + 2
		for j < len(text) && text[j] != 0x07 && text[j] != 0x1b {
			j++
		}
		if j < len(text) {
			if text[j] == 0x07 {
				return j + 1
			}
			if text[j] == 0x1b && j+1 < len(text) && text[j+1] == '\\' {
				return j + 2
			}
		}
		return i + 2 // 2-byte Fe fallback (\x1b])
	case 'P', 'X', '^', '_':
		j := i + 2
		for j < len(text) && text[j] != 0x1b {
			j++
		}
		if j+1 < len(text) && text[j] == 0x1b && text[j+1] == '\\' {
			return j + 2
		}
		return i + 2 // 2-byte Fe fallback
	default:
		if (next >= '@' && next <= 'Z') || (next >= '\\' && next <= '_') {
			return i + 2
		}
		return 0
	}
}

// matchCSIBody matches [0-?]*[ -/]*[@-~] starting at pos.
func matchCSIBody(text string, pos int) int {
	j := pos
	for j < len(text) && text[j] >= 0x30 && text[j] <= 0x3f {
		j++
	}
	for j < len(text) && text[j] >= 0x20 && text[j] <= 0x2f {
		j++
	}
	if j < len(text) && text[j] >= 0x40 && text[j] <= 0x7e {
		return j + 1
	}
	return 0
}

// match8BitOSCBody matches [^\x07\x1b\u009c\u009d]*(?:\x07|\x1b\\|\u009c)
// starting at pos.
func match8BitOSCBody(text string, pos int) int {
	for j := pos; j < len(text); {
		c := text[j]
		if c == 0x07 {
			return j + 1
		}
		if c == 0x1b {
			if j+1 < len(text) && text[j+1] == '\\' {
				return j + 2
			}
			return 0
		}
		if c < utf8.RuneSelf {
			j++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[j:])
		if r == '\u009c' {
			return j + size
		}
		if r == '\u009d' {
			return 0
		}
		j += size
	}
	return 0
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

// asciiLower lower-cases ASCII A-Z and leaves every other byte alone.
func asciiLower(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b.Len() == 0 {
				b.Grow(len(s))
				b.WriteString(s[:i])
			}
			b.WriteByte(c + ('a' - 'A'))
		} else if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

// PhoneLike masks phone-like digit runs in a single linear-time pass while
// preserving UUIDs, versioned entity hashes, ISO 8601 dates/timestamps, IP
// addresses, ports, and durations:
//   - '+' and at least 7 digits separated by spaces, dashes, dots, or parens
//   - any uninterrupted run of at least 8 digits
//   - at least 8 digits separated by spaces, dashes, or parens when not
//     preceded by [0-9A-Za-z\-\u2010-\u2015]
func PhoneLike(text string) string {
	if len(text) < 7 || !strings.ContainsAny(text, "0123456789") {
		return text
	}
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
	month := (text[i+5]-'0')*10 + (text[i+6] - '0')
	day := (text[i+8]-'0')*10 + (text[i+9] - '0')
	if month < 1 || month > 12 || day < 1 || day > 31 {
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

func isASCIISpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

func isArgTokenByte(b byte) bool {
	return isASCIIAlnumByte(b) || b == '_' || b == '-'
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
